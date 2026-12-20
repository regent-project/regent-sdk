//! The command running one script action on a POSIX or Windows machine:
//! a private temporary directory holding the context file and the script,
//! the environment, the interpreter, then cleanup.

use crate::hosts::transports::shell_quote;
use crate::runbook::Interpreter;
use crate::runbook::action::HttpAction;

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

/// The script as written to its file: PowerShell scripts get the lines
/// making them stop at the first error.
fn script_text(interpreter: Interpreter, script: &str) -> String {
    match interpreter {
        Interpreter::Pwsh => format!("{PWSH_PRELUDE}{script}"),
        Interpreter::PowerShell => format!("{POWERSHELL_PRELUDE}{script}"),
        Interpreter::Sh | Interpreter::Bash | Interpreter::Python | Interpreter::Cmd => {
            script.to_string()
        }
    }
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

/// The command (`sh` script for [`Target::Posix`], PowerShell script for
/// [`Target::Windows`]) running `script`; `Err` when the interpreter does
/// not exist there.
pub(crate) fn build(
    target: Target,
    interpreter: Interpreter,
    script: &str,
    env: &[(String, String)],
    context_json: &str,
) -> Result<String, String> {
    match target {
        Target::Posix => posix(interpreter, script, env, context_json),
        Target::Windows => windows(interpreter, script, env, context_json),
    }
}

fn posix(
    interpreter: Interpreter,
    script: &str,
    env: &[(String, String)],
    context_json: &str,
) -> Result<String, String> {
    let file = format!("\"$d/script{}\"", interpreter.extension());
    let run = match interpreter {
        Interpreter::Sh => format!("sh -e {file}"),
        Interpreter::Bash => format!(
            "command -v bash >/dev/null 2>&1 || {{ echo 'bash is not installed' >&2; exit 127; }}\nbash -e -o pipefail {file}"
        ),
        Interpreter::Python => format!(
            "if command -v python3 >/dev/null 2>&1; then py=python3\nelif command -v python >/dev/null 2>&1; then py=python\nelse echo 'python is not installed' >&2; exit 127\nfi\n\"$py\" {file}"
        ),
        Interpreter::Pwsh => format!(
            "command -v pwsh >/dev/null 2>&1 || {{ echo 'pwsh (PowerShell 7.3+) is not installed' >&2; exit 127; }}\npwsh -NoProfile -NonInteractive -File {file}"
        ),
        Interpreter::PowerShell | Interpreter::Cmd => {
            return Err(format!("{interpreter:?} needs a Windows host"));
        }
    };
    let mut out = String::from(
        "umask 077\nd=$(mktemp -d \"${TMPDIR:-/tmp}/regent-runbook.XXXXXX\") || exit 125\ntrap 'rm -rf \"$d\"' EXIT\n",
    );
    out.push_str(&format!(
        "printf '%s' {} > \"$d/context.json\"\n",
        shell_quote(context_json)
    ));
    out.push_str(&format!(
        "printf '%s' {} > {file}\n",
        shell_quote(&script_text(interpreter, script))
    ));
    for (name, value) in env {
        out.push_str(&format!("export {name}={}\n", shell_quote(value)));
    }
    out.push_str("export REGENT_CONTEXT_FILE=\"$d/context.json\"\n");
    out.push_str(&run);
    out.push('\n');
    Ok(out)
}

fn windows(
    interpreter: Interpreter,
    script: &str,
    env: &[(String, String)],
    context_json: &str,
) -> Result<String, String> {
    let invoke = match interpreter {
        Interpreter::Pwsh => {
            "if (-not (Get-Command pwsh -ErrorAction SilentlyContinue)) { [Console]::Error.WriteLine('pwsh (PowerShell 7.3+) is not installed'); exit 127 }\n& pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script"
        }
        Interpreter::PowerShell => {
            "& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script"
        }
        Interpreter::Python => {
            "$py = Get-Command python -ErrorAction SilentlyContinue\nif (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }\nif (-not $py) { [Console]::Error.WriteLine('python is not installed'); exit 127 }\n& $py.Source $script"
        }
        Interpreter::Cmd => "& cmd.exe /d /c $script",
        Interpreter::Sh | Interpreter::Bash => {
            return Err(format!("{interpreter:?} needs a POSIX host"));
        }
    };
    let bom = matches!(interpreter, Interpreter::Pwsh | Interpreter::PowerShell);
    let mut out = String::from(
        "$d = Join-Path ([IO.Path]::GetTempPath()) ('regent-runbook-' + [guid]::NewGuid().ToString('N'))\nNew-Item -ItemType Directory -Path $d | Out-Null\n$code = 1\ntry {\n",
    );
    out.push_str(&format!(
        "$context = Join-Path $d 'context.json'\n[IO.File]::WriteAllText($context, {}, (New-Object System.Text.UTF8Encoding $false))\n",
        ps_quote(context_json)
    ));
    out.push_str(&format!(
        "$script = Join-Path $d 'script{}'\n[IO.File]::WriteAllText($script, {}, (New-Object System.Text.UTF8Encoding ${bom}))\n",
        interpreter.extension(),
        ps_quote(&script_text(interpreter, script)),
    ));
    for (name, value) in env {
        out.push_str(&format!("$env:{name} = {}\n", ps_quote(value)));
    }
    out.push_str("$env:REGENT_CONTEXT_FILE = $context\n$ErrorActionPreference = 'Continue'\n");
    out.push_str(invoke);
    out.push_str(
        "\n$code = $LASTEXITCODE\n} finally { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }\nexit $code\n",
    );
    Ok(out)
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

    #[test]
    fn values_are_quoted() {
        let env = vec![(
            "REGENT_INPUT_POOL".to_string(),
            "it's $(rm -rf /)".to_string(),
        )];
        let posix = build(Target::Posix, Interpreter::Bash, "echo hi", &env, "{}").unwrap();
        assert!(
            posix.contains(r"export REGENT_INPUT_POOL='it'\''s $(rm -rf /)'"),
            "{posix}"
        );
        assert!(posix.contains("bash -e -o pipefail \"$d/script.sh\""));
        let windows = build(Target::Windows, Interpreter::Pwsh, "Get-Date", &env, "{}").unwrap();
        assert!(
            windows.contains("$env:REGENT_INPUT_POOL = 'it''s $(rm -rf /)'"),
            "{windows}"
        );
    }

    #[test]
    fn interpreters_belong_to_their_os() {
        assert!(build(Target::Posix, Interpreter::Cmd, "dir", &[], "{}").is_err());
        assert!(build(Target::Posix, Interpreter::PowerShell, "dir", &[], "{}").is_err());
        assert!(build(Target::Windows, Interpreter::Sh, "ls", &[], "{}").is_err());
        assert!(build(Target::Windows, Interpreter::Cmd, "dir", &[], "{}").is_ok());
    }

    #[test]
    fn env_names() {
        assert_eq!(
            env_name("REGENT_VAR_", "data-center.1"),
            "REGENT_VAR_DATA_CENTER_1"
        );
    }
}
