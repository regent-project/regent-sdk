//! Running one script action on a POSIX or Windows machine: files written to
//! a private directory (the script, those it needs, the context, a launcher
//! setting the environment), then one short command running the launcher.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::hosts::transports::shell_quote;
use crate::runbook::action::{HttpAction, ScriptAction, is_absolute};
use crate::runbook::{Interpreter, ScriptFile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Posix,
    Windows,
}

/// A PowerShell single-quoted string literal.
fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

const PWSH_PRELUDE: &str = "if ($PSVersionTable.PSVersion -lt [version]'7.3') { [Console]::Error.WriteLine(\"Pwsh needs PowerShell 7.3 or later, found $($PSVersionTable.PSVersion)\"); exit 127 }\n$ErrorActionPreference = 'Stop'\n$PSNativeCommandUseErrorActionPreference = $true\n";

const POWERSHELL_PRELUDE: &str = "$ErrorActionPreference = 'Stop'\n";

/// Where statements may start in a PowerShell script: after its `using`
/// lines and `param(...)` block, which must come first. `None`: `begin` /
/// `process` / `end` blocks follow, no statement fits.
fn first_statement(script: &str) -> Option<usize> {
    let bytes = script.as_bytes();
    let word_at = |at: usize, word: &str| {
        script
            .get(at..at + word.len())
            .is_some_and(|found| found.eq_ignore_ascii_case(word))
            && !bytes
                .get(at + word.len())
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    };
    let mut start = 0;
    let mut at = 0;
    loop {
        at = skip_blank(bytes, at);
        if word_at(at, "using") {
            while at < bytes.len() && bytes[at] != b'\n' {
                at += 1;
            }
            start = at;
        } else if bytes.get(at) == Some(&b'[') {
            // an attribute of `param`, or an expression: known at `param`
            match skip_group(bytes, at) {
                Some(end) => at = end,
                None => return Some(start),
            }
        } else if word_at(at, "param") {
            let open = skip_blank(bytes, at + "param".len());
            if bytes.get(open) != Some(&b'(') {
                return Some(start);
            }
            let Some(end) = skip_group(bytes, open) else {
                return Some(start);
            };
            let next = skip_blank(bytes, end);
            let blocks = ["begin", "process", "end", "dynamicparam", "clean"]
                .iter()
                .any(|word| word_at(next, word));
            return (!blocks).then_some(end);
        } else {
            return Some(start);
        }
    }
}

fn skip_blank(bytes: &[u8], mut at: usize) -> usize {
    loop {
        match bytes.get(at) {
            Some(b) if b.is_ascii_whitespace() => at += 1,
            Some(b'#') => {
                while at < bytes.len() && bytes[at] != b'\n' {
                    at += 1;
                }
            }
            Some(b'<') if bytes.get(at + 1) == Some(&b'#') => {
                at += 2;
                while at < bytes.len() && !bytes[at..].starts_with(b"#>") {
                    at += 1;
                }
                at = (at + 2).min(bytes.len());
            }
            Some(_) | None => return at,
        }
    }
}

/// After the group opened at `at`; strings and comments may hold brackets.
fn skip_group(bytes: &[u8], mut at: usize) -> Option<usize> {
    let mut depth = 0usize;
    while at < bytes.len() {
        match bytes[at] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            b'`' => at += 1,
            quote @ (b'\'' | b'"') => {
                at += 1;
                while *bytes.get(at)? != quote {
                    if quote == b'"' && bytes[at] == b'`' {
                        at += 1;
                    }
                    at += 1;
                }
            }
            b'#' => {
                at = skip_blank(bytes, at);
                continue;
            }
            b'<' if bytes.get(at + 1) == Some(&b'#') => {
                at = skip_blank(bytes, at);
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// The script as written to its file: PowerShell scripts get the lines
/// making them stop at the first error.
fn script_text(
    interpreter: &Interpreter,
    script: &str,
    stop_on_error: bool,
) -> Result<Vec<u8>, String> {
    let prelude = match interpreter {
        Interpreter::Pwsh => PWSH_PRELUDE,
        Interpreter::PowerShell => POWERSHELL_PRELUDE,
        Interpreter::Sh
        | Interpreter::Bash
        | Interpreter::Python
        | Interpreter::Cmd
        | Interpreter::Other { program: _ } => return Ok(script.as_bytes().to_vec()),
    };
    // PowerShell 5.1 reads a file without a mark as ANSI
    let script = script.trim_start_matches('\u{feff}');
    let mut out = String::from('\u{feff}');
    if stop_on_error {
        let at = first_statement(script).ok_or(
            "StopOnError does not fit a script made of begin / process / end blocks: set $ErrorActionPreference in it, and StopOnError: false",
        )?;
        out.push_str(&script[..at]);
        if at > 0 {
            out.push('\n');
        }
        out.push_str(prelude);
        out.push_str(&script[at..]);
    } else {
        out.push_str(script);
    }
    Ok(out.into_bytes())
}

/// `REGENT_VAR_<NAME>`: upper case, anything but letters and digits as `_`.
pub(crate) fn env_name(prefix: &str, name: &str) -> String {
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("{prefix}{name}")
}

/// What an action runs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Script<'a> {
    pub interpreter: &'a Interpreter,
    pub code: Code<'a>,
    pub args: &'a [String],
    pub stop_on_error: bool,
    pub working_directory: Option<&'a str>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Code<'a> {
    Inline(&'a str),
    Files {
        entrypoint: &'a str,
        files: &'a BTreeMap<String, ScriptFile>,
    },
}

impl<'a> Script<'a> {
    pub(crate) fn inline(interpreter: &'a Interpreter, text: &'a str) -> Self {
        Self {
            interpreter,
            code: Code::Inline(text),
            args: &[],
            stop_on_error: true,
            working_directory: None,
        }
    }

    pub(crate) fn of(action: &'a ScriptAction) -> Result<Self, String> {
        let code = match (&action.inline, &action.entrypoint) {
            (Some(text), None) => Code::Inline(text),
            (None, Some(entrypoint)) if action.is_resolved() => Code::Files {
                entrypoint,
                files: &action.files,
            },
            (None, Some(entrypoint)) => {
                return Err(match &action.source {
                    Some(source) => {
                        format!("{entrypoint} of source {source} was not read (regency does it)")
                    }
                    None => format!("{entrypoint} was not read (Runbook::from_file)"),
                });
            }
            (Some(_), Some(_)) | (None, None) => {
                return Err("a Script needs Inline or Entrypoint".to_string());
            }
        };
        Ok(Self {
            interpreter: &action.interpreter,
            code,
            args: &action.args,
            stop_on_error: action.stop_on_error,
            working_directory: action.working_directory.as_deref(),
        })
    }
}

impl Script<'_> {
    /// For people (live view): an inline script's text, or the command line.
    pub(crate) fn describe(&self) -> String {
        match self.code {
            Code::Inline(text) => text.to_string(),
            Code::Files {
                entrypoint,
                files: _,
            } => {
                let mut line = match self.interpreter {
                    Interpreter::Other { program } => program.clone(),
                    known => format!("{known:?}").to_lowercase(),
                };
                for word in std::iter::once(entrypoint).chain(self.args.iter().map(String::as_str))
                {
                    let plain = !word.is_empty()
                        && word
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "-_./:=,@%+".contains(c));
                    line.push(' ');
                    if plain {
                        line.push_str(word);
                    } else {
                        line.push_str(&shell_quote(word));
                    }
                }
                line
            }
        }
    }
}

/// A file to write before the run (absolute path on the target).
#[derive(Debug)]
pub(crate) struct Planned {
    pub path: String,
    pub content: Vec<u8>,
    pub executable: bool,
}

/// What to write below `dir` (not created yet), then what to run.
#[derive(Debug)]
pub(crate) struct Plan {
    pub files: Vec<Planned>,
    /// An `sh` command line, or a PowerShell script.
    pub command: String,
}

/// `Err` when the interpreter does not exist on `target`.
pub(crate) fn plan(
    target: Target,
    dir: &str,
    script: &Script<'_>,
    env: &[(String, String)],
    context_json: &str,
) -> Result<Plan, String> {
    let join = |base: &str, path: &str| match target {
        Target::Posix => format!("{base}/{path}"),
        Target::Windows => format!("{base}\\{}", path.replace('/', "\\")),
    };
    let private = |path: String, content: Vec<u8>| Planned {
        path,
        content,
        executable: false,
    };
    let context = join(dir, "context.json");
    let mut files = vec![private(context.clone(), context_json.as_bytes().to_vec())];
    let (file, default_directory) = match script.code {
        Code::Inline(text) => {
            let file = join(dir, &format!("script{}", script.interpreter.extension()));
            files.push(private(
                file.clone(),
                script_text(script.interpreter, text, script.stop_on_error)?,
            ));
            (file, None)
        }
        Code::Files {
            entrypoint,
            files: sent,
        } => {
            let root = join(dir, "files");
            for (path, file) in sent {
                let content = match file.text() {
                    Some(text) if path == entrypoint => {
                        script_text(script.interpreter, text, script.stop_on_error)?
                    }
                    Some(_) | None => file.bytes()?,
                };
                files.push(Planned {
                    path: join(&root, path),
                    content,
                    executable: file.is_executable(),
                });
            }
            (join(&root, entrypoint), Some(root))
        }
    };
    let directory = match (script.working_directory, default_directory) {
        (Some(directory), _) if is_absolute(directory) => Some(directory.to_string()),
        (Some("."), root) | (None, root) => root,
        (Some(directory), Some(root)) => Some(join(&root, directory)),
        (Some(directory), None) => return Err(format!("{directory}: not absolute")),
    };
    let mut env = env.to_vec();
    env.push(("REGENT_CONTEXT_FILE".to_string(), context));
    let (name, launcher, command) = match target {
        Target::Posix => {
            let path = join(dir, "run");
            let command = format!("sh {}", shell_quote(&path));
            (
                path,
                posix(dir, script, &file, directory.as_deref(), &env)?,
                command,
            )
        }
        Target::Windows => {
            let path = join(dir, "run.ps1");
            let command = format!("& {}\nexit $LASTEXITCODE", ps_quote(&path));
            let launcher = windows(dir, script, &file, directory.as_deref(), &env)?;
            (path, format!("\u{feff}{launcher}"), command)
        }
    };
    files.push(private(name, launcher.into_bytes()));
    Ok(Plan { files, command })
}

fn posix(
    dir: &str,
    script: &Script<'_>,
    file: &str,
    directory: Option<&str>,
    env: &[(String, String)],
) -> Result<String, String> {
    let file = shell_quote(file);
    let stop = script.stop_on_error;
    let found = |program: &str, what: &str| {
        format!(
            "command -v {program} >/dev/null 2>&1 || {{ echo '{what} is not installed' >&2; exit 127; }}\n"
        )
    };
    let mut run = match script.interpreter {
        Interpreter::Sh => format!("sh{} {file}", if stop { " -e" } else { "" }),
        Interpreter::Bash => format!(
            "{}bash{} {file}",
            found("bash", "bash"),
            if stop { " -e -o pipefail" } else { "" }
        ),
        Interpreter::Python => format!(
            "if command -v python3 >/dev/null 2>&1; then py=python3\nelif command -v python >/dev/null 2>&1; then py=python\nelse echo 'python is not installed' >&2; exit 127\nfi\n\"$py\" {file}"
        ),
        Interpreter::Pwsh => format!(
            "{}pwsh -NoProfile -NonInteractive -File {file}",
            found("pwsh", "pwsh (PowerShell 7.3+)")
        ),
        // a missing program: the shell's own message and 127
        Interpreter::Other { program } => format!("{} {file}", shell_quote(program)),
        Interpreter::PowerShell | Interpreter::Cmd => {
            return Err(format!("{:?} needs a Windows host", script.interpreter));
        }
    };
    for arg in script.args {
        run.push(' ');
        run.push_str(&shell_quote(arg));
    }
    let mut out = format!(
        "trap {} EXIT\n",
        shell_quote(&format!("rm -rf {}", shell_quote(dir)))
    );
    for (name, value) in env {
        out.push_str(&format!("export {name}={}\n", shell_quote(value)));
    }
    if let Some(directory) = directory {
        out.push_str(&format!("cd {} || exit 126\n", shell_quote(directory)));
    }
    out.push_str(&run);
    out.push('\n');
    Ok(out)
}

fn windows(
    dir: &str,
    script: &Script<'_>,
    file: &str,
    directory: Option<&str>,
    env: &[(String, String)],
) -> Result<String, String> {
    let mut args = String::new();
    for arg in script.args {
        if *script.interpreter == Interpreter::Cmd
            && arg.contains(['&', '|', '<', '>', '^', '%', '!', '"', '(', ')', '\r', '\n'])
        {
            return Err(format!(
                "cmd.exe would interpret the argument {arg:?}: read an input's environment variable instead"
            ));
        }
        args.push(' ');
        args.push_str(&ps_quote(arg));
    }
    let file = ps_quote(file);
    let invoke = match script.interpreter {
        Interpreter::Pwsh => format!(
            "if (-not (Get-Command pwsh -ErrorAction SilentlyContinue)) {{ [Console]::Error.WriteLine('pwsh (PowerShell 7.3+) is not installed'); exit 127 }}\n& pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {file}{args}"
        ),
        Interpreter::PowerShell => format!(
            "& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {file}{args}"
        ),
        Interpreter::Python => format!(
            "$py = Get-Command python -ErrorAction SilentlyContinue\nif (-not $py) {{ $py = Get-Command py -ErrorAction SilentlyContinue }}\nif (-not $py) {{ [Console]::Error.WriteLine('python is not installed'); exit 127 }}\n& $py.Source {file}{args}"
        ),
        Interpreter::Cmd => format!("& cmd.exe /d /c {file}{args}"),
        Interpreter::Other { program } => {
            let program = ps_quote(program);
            format!(
                "if (-not (Get-Command {program} -ErrorAction SilentlyContinue)) {{ [Console]::Error.WriteLine({program} + ' is not installed'); exit 127 }}\n& {program} {file}{args}"
            )
        }
        Interpreter::Sh | Interpreter::Bash => {
            return Err(format!("{:?} needs a POSIX host", script.interpreter));
        }
    };
    let mut out = String::from("$code = 1\ntry {\n");
    for (name, value) in env {
        out.push_str(&format!("$env:{name} = {}\n", ps_quote(value)));
    }
    if let Some(directory) = directory {
        out.push_str(&format!(
            "Set-Location -LiteralPath {} -ErrorAction Stop\n",
            ps_quote(directory)
        ));
    }
    out.push_str("$ErrorActionPreference = 'Continue'\n");
    out.push_str(&invoke);
    // a directory in use cannot be deleted: leave it first
    out.push_str(&format!(
        "\n$code = $LASTEXITCODE\n}} finally {{ Set-Location ([IO.Path]::GetTempPath()); Remove-Item -LiteralPath {} -Recurse -Force -ErrorAction SilentlyContinue }}\nexit $code\n",
        ps_quote(dir)
    ));
    Ok(out)
}

/// Create a run's directory with `shared` in it, printing its path last.
pub(crate) fn open(target: Target) -> &'static str {
    match target {
        Target::Posix => {
            "umask 077\nd=$(mktemp -d \"${TMPDIR:-/tmp}/regent-runbook.XXXXXX\") && mkdir \"$d/shared\" && printf '\\n%s\\n' \"$d\""
        }
        Target::Windows => {
            "$d = Join-Path ([IO.Path]::GetTempPath()) ('regent-runbook-' + [guid]::NewGuid().ToString('N'))\nNew-Item -ItemType Directory -Path (Join-Path $d 'shared') | Out-Null\nWrite-Output $d"
        }
    }
}

/// The path [`open`] printed.
pub(crate) fn opened(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .filter(|path| is_absolute(path) && path.contains("regent-runbook"))
        .map(str::to_string)
}

pub(crate) fn close(target: Target, dir: &str) -> String {
    match target {
        Target::Posix => format!("rm -rf {}", shell_quote(dir)),
        Target::Windows => format!(
            "Remove-Item -LiteralPath {} -Recurse -Force -ErrorAction SilentlyContinue",
            ps_quote(dir)
        ),
    }
}

/// Linux refuses an argument of 128 KiB or more, and a whole `sh -c` command
/// is one argument.
const COMMAND_WEIGHT: usize = 90_000;

/// A `'` grows at each of the three levels of quoting it goes through
/// (its own, `sh -c`, `sudo sh -c`).
fn weight(c: char) -> usize {
    if c == '\'' { 40 } else { c.len_utf8() }
}

/// The `sh` commands writing `files` (private, or executable by their owner).
pub(crate) fn posix_writes(files: &[Planned]) -> Vec<String> {
    const START: &str = "umask 077\nset -e\n";
    let mut commands = Vec::new();
    let mut command = START.to_string();
    let mut used = 0;
    let mut push = |line: String| {
        let cost: usize = line.chars().map(weight).sum();
        if used > 0 && used + cost > COMMAND_WEIGHT {
            commands.push(std::mem::replace(&mut command, START.to_string()));
            used = 0;
        }
        command.push_str(&line);
        used += cost;
    };
    for file in files {
        let path = shell_quote(&file.path);
        if let Some((parent, _)) = file.path.rsplit_once('/') {
            push(format!("mkdir -p {}\n", shell_quote(parent)));
        }
        push(format!(": > {path}\n"));
        match std::str::from_utf8(&file.content) {
            Ok(text) if !text.contains('\0') => {
                let mut chunk = String::new();
                let mut size = 0;
                for c in text.chars() {
                    // two chunks share a command
                    if size + weight(c) > COMMAND_WEIGHT / 2 - 1000 {
                        push(format!(
                            "printf '%s' {} >> {path}\n",
                            shell_quote(&std::mem::take(&mut chunk))
                        ));
                        size = 0;
                    }
                    size += weight(c);
                    chunk.push(c);
                }
                if !chunk.is_empty() {
                    push(format!("printf '%s' {} >> {path}\n", shell_quote(&chunk)));
                }
            }
            Ok(_) | Err(_) => {
                for chunk in file.content.chunks(30_000) {
                    push(format!(
                        "printf '%s' {} | base64 -d >> {path}\n",
                        STANDARD.encode(chunk)
                    ));
                }
            }
        }
        if file.executable {
            push(format!("chmod 700 {path}\n"));
        }
    }
    commands.push(command);
    commands
}

/// An HTTP request as a script of the target's shell (`Sh` / `PowerShell`).
pub(crate) fn http(
    target: Target,
    http: &HttpAction,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> (Interpreter, String) {
    match target {
        Target::Posix => {
            let mut curl = format!(
                "code=$(curl -sS -o \"$b\" -w '%{{http_code}}' -X {}",
                shell_quote(&http.method)
            );
            if http.insecure {
                curl.push_str(" -k");
            }
            for (name, value) in headers {
                curl.push_str(&format!(" -H {}", shell_quote(&format!("{name}: {value}"))));
            }
            if let Some(body) = body {
                curl.push_str(&format!(" --data-binary {}", shell_quote(body)));
            }
            curl.push_str(&format!(" {})", shell_quote(url)));
            let accepted = if http.status.is_empty() {
                "2??|3??".to_string()
            } else {
                http.status
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join("|")
            };
            let script = format!(
                "command -v curl >/dev/null 2>&1 || {{ echo 'curl is not installed' >&2; exit 127; }}\nb=$(mktemp)\ntrap 'rm -f \"$b\"' EXIT\nrc=0\n{curl} || rc=$?\ncat \"$b\"\n[ \"$rc\" -eq 0 ] || exit \"$rc\"\necho \"status $code\" >&2\ncase \"$code\" in\n  {accepted}) ;;\n  *) exit 1 ;;\nesac\n"
            );
            (Interpreter::Sh, script)
        }
        Target::Windows => {
            let mut script = String::new();
            if http.insecure {
                script.push_str(
                    "[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }\n",
                );
            }
            script.push_str("$h = @{}\n");
            for (name, value) in headers {
                script.push_str(&format!("$h[{}] = {}\n", ps_quote(name), ps_quote(value)));
            }
            let body = body
                .map(|body| format!(" -Body {}", ps_quote(body)))
                .unwrap_or_default();
            let accepted = if http.status.is_empty() {
                "$code -ge 200 -and $code -lt 400".to_string()
            } else {
                format!(
                    "@({}) -contains $code",
                    http.status
                        .iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            script.push_str(&format!(
                "try {{\n  $r = Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Method {method} -Uri {url} -Headers $h{body}\n  $code = [int]$r.StatusCode\n  Write-Output $r.Content\n}} catch {{\n  if ($_.Exception.Response) {{ $code = [int]$_.Exception.Response.StatusCode }} else {{ throw }}\n}}\n[Console]::Error.WriteLine(\"status $code\")\nif ({accepted}) {{ exit 0 }} else {{ exit 1 }}\n",
                method = ps_quote(&http.method),
                url = ps_quote(url),
            ));
            (Interpreter::PowerShell, script)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launcher(target: Target, script: &Script<'_>, env: &[(String, String)]) -> String {
        let plan = plan(target, "/tmp/d", script, env, "{}").unwrap();
        String::from_utf8(plan.files.last().unwrap().content.clone()).unwrap()
    }

    #[test]
    fn values_are_quoted() {
        let env = vec![(
            "REGENT_INPUT_POOL".to_string(),
            "it's $(rm -rf /)".to_string(),
        )];
        let args = ["--name".to_string(), "it's $(x)".to_string()];
        let script = Script {
            args: &args,
            ..Script::inline(&Interpreter::Bash, "echo hi")
        };
        let posix = launcher(Target::Posix, &script, &env);
        assert!(
            posix.contains(r"export REGENT_INPUT_POOL='it'\''s $(rm -rf /)'"),
            "{posix}"
        );
        assert!(
            posix.contains(r"bash -e -o pipefail '/tmp/d/script.sh' '--name' 'it'\''s $(x)'"),
            "{posix}"
        );
        let script = Script {
            args: &args,
            ..Script::inline(&Interpreter::Pwsh, "Get-Date")
        };
        let windows = launcher(Target::Windows, &script, &env);
        assert!(
            windows.contains("$env:REGENT_INPUT_POOL = 'it''s $(rm -rf /)'")
                && windows.contains("script.ps1' '--name' 'it''s $(x)'"),
            "{windows}"
        );
    }

    #[test]
    fn interpreters_belong_to_their_os() {
        let runs = |target, interpreter: Interpreter| {
            plan(target, "/d", &Script::inline(&interpreter, "x"), &[], "{}").is_ok()
        };
        assert!(!runs(Target::Posix, Interpreter::Cmd));
        assert!(!runs(Target::Posix, Interpreter::PowerShell));
        assert!(!runs(Target::Windows, Interpreter::Sh));
        assert!(runs(Target::Windows, Interpreter::Cmd));
        let args = ["a&calc".to_string()];
        let script = Script {
            args: &args,
            ..Script::inline(&Interpreter::Cmd, "x")
        };
        assert!(plan(Target::Windows, "/d", &script, &[], "{}").is_err());
    }

    #[test]
    fn powershell_starts_after_its_parameters() {
        let stopping = |script: &str| {
            script_text(&Interpreter::PowerShell, script, true)
                .map(|text| String::from_utf8(text).unwrap())
        };
        assert_eq!(
            stopping("Get-Date\n").unwrap(),
            format!("\u{feff}{POWERSHELL_PRELUDE}Get-Date\n")
        );
        let param = "# purge\n[CmdletBinding()]\nparam(\n  [int]$Days = 7, # )\n  [string]$Text = \")`\"\"\n)";
        assert_eq!(
            stopping(&format!("{param}\nGet-Date\n")).unwrap(),
            format!("\u{feff}{param}\n{POWERSHELL_PRELUDE}\nGet-Date\n")
        );
        assert_eq!(
            stopping("[Console]::WriteLine('x')\n").unwrap(),
            format!("\u{feff}{POWERSHELL_PRELUDE}[Console]::WriteLine('x')\n")
        );
        assert!(stopping("param($a)\nprocess { $a }\n").is_err());
        assert_eq!(
            script_text(&Interpreter::PowerShell, "Get-Date", false).unwrap(),
            "\u{feff}Get-Date".as_bytes()
        );
    }

    #[test]
    fn writes_stay_below_the_argument_limit() {
        let quotes = Planned {
            path: "/tmp/d/files/quotes.sh".to_string(),
            content: "echo 'é'\n".repeat(20_000).into_bytes(),
            executable: true,
        };
        let binary = Planned {
            path: "/tmp/d/files/data.bin".to_string(),
            content: vec![0; 200_000],
            executable: false,
        };
        let commands = posix_writes(&[quotes, binary]);
        assert!(commands.len() > 2);
        for command in &commands {
            let sent = shell_quote(&format!("sh -c {}", shell_quote(command)));
            assert!(sent.len() < 128 * 1024, "{}", sent.len());
        }
    }

    #[test]
    fn the_opened_path_is_the_last_line() {
        assert_eq!(
            opened("Welcome\n\n/tmp/regent-runbook.x1\n").as_deref(),
            Some("/tmp/regent-runbook.x1")
        );
        assert_eq!(opened("mktemp: no space"), None);
    }

    #[test]
    fn env_names() {
        assert_eq!(
            env_name("REGENT_VAR_", "data-center.1"),
            "REGENT_VAR_DATA_CENTER_1"
        );
    }
}
