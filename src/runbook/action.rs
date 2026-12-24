//! What a runbook's actions do.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::hosts::privilege::Become;
use crate::runbook::files::{self, ScriptFile};
use crate::state::attribute::Remediation;
use crate::state::attribute::shell::command::CommandDesiredState;
use crate::state::attribute::system::service::{ServiceInternalOperation, ServiceOperation};
use crate::state::attribute::windows::iis_app_pool::{
    IisAppPoolInternalOperation, IisAppPoolOperation,
};
use crate::state::desired_state::Parameter;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunbookAction {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// For people, in Markdown, about this step. Never run nor rendered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guide: Option<String>,
    #[serde(default = "no_become", skip_serializing_if = "is_no_become")]
    pub r#become: Become,
    /// Go on with the next action when this one fails (kept in the report,
    /// marked "continued"; the runbook's exit code ignores it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub continue_on_error: bool,
    /// This action's (default: what is left of the runbook's).
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub timeout: Option<Duration>,
    pub detail: ActionDetail,
}

fn no_become() -> Become {
    Become::None
}

fn is_no_become(r#become: &Become) -> bool {
    *r#become == Become::None
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ActionDetail {
    /// A script run by an interpreter.
    Script(ScriptAction),
    /// One command line (`sh -e` on POSIX hosts, PowerShell on Windows).
    Command(CommandDesiredState),
    /// Start, stop, restart or reload a service.
    Service(ServiceAction),
    /// An HTTP request (`curl` on POSIX, PowerShell on Windows).
    Http(HttpAction),
    /// Start, stop, recycle or restart an IIS application pool (Windows).
    IisAppPool(IisAppPoolAction),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScriptAction {
    pub interpreter: Interpreter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline: Option<String>,
    /// The Git source holding `Entrypoint`, resolved by a control plane
    /// (regency); without it, files are next to the runbook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Tag or commit of `Source` (default: its branch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#ref: Option<String>,
    /// The script's file, instead of `Inline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    /// Other files it needs ([`files`](super::files): patterns).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// The content of `Entrypoint` and its files, by path, once read
    /// ([`Runbook::load_files`](super::Runbook::load_files),
    /// [`ScriptAction::resolve`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub files: BTreeMap<String, ScriptFile>,
    /// One element = one argument, rendered with Tera, never split by a
    /// shell. `Secret` inputs are refused (arguments show in `ps`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// `false`: run the script as written, its exit code decides.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub stop_on_error: bool,
    /// Relative to the script's files (default: their root), or absolute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    /// Render the script (not its other files) with Tera before running it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub render: bool,
}

fn yes() -> bool {
    true
}

fn is_yes(value: &bool) -> bool {
    *value
}

impl ScriptAction {
    fn new(interpreter: Interpreter) -> Self {
        Self {
            interpreter,
            inline: None,
            source: None,
            r#ref: None,
            entrypoint: None,
            include: Vec::new(),
            exclude: Vec::new(),
            files: BTreeMap::new(),
            args: Vec::new(),
            stop_on_error: true,
            working_directory: None,
            render: false,
        }
    }

    pub fn inline(interpreter: Interpreter, text: &str) -> Self {
        Self {
            inline: Some(text.to_string()),
            ..Self::new(interpreter)
        }
    }

    pub fn entrypoint(interpreter: Interpreter, path: &str) -> Self {
        Self {
            entrypoint: Some(path.to_string()),
            ..Self::new(interpreter)
        }
    }

    pub fn with_args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Its text or the content of its files is there: it can run.
    pub fn is_resolved(&self) -> bool {
        match &self.entrypoint {
            Some(entrypoint) => self.files.contains_key(entrypoint),
            None => self.inline.is_some(),
        }
    }

    /// Among `available` (paths), the files this script takes
    /// ([`files::select`](super::files::select)).
    pub fn select<'a>(
        &self,
        available: impl IntoIterator<Item = &'a str>,
    ) -> Result<BTreeSet<String>, String> {
        let entrypoint = self.entrypoint.as_deref().ok_or("no Entrypoint")?;
        files::select(entrypoint, &self.include, &self.exclude, available)
    }

    /// Give the content of the files [`select`](Self::select) named.
    pub fn resolve(&mut self, files: BTreeMap<String, ScriptFile>) -> Result<(), String> {
        let previous = std::mem::replace(&mut self.files, files);
        self.check().inspect_err(|_| self.files = previous)
    }

    fn check(&self) -> Result<(), String> {
        let Self {
            interpreter,
            inline,
            source,
            r#ref,
            entrypoint,
            include,
            exclude,
            files,
            args: _,
            stop_on_error: _,
            working_directory,
            render: _,
        } = self;
        if let Interpreter::Other { program } = interpreter
            && (program.trim().is_empty() || program.contains(['\n', '\0']))
        {
            return Err("Interpreter Other needs a Program".to_string());
        }
        match (inline, entrypoint) {
            (Some(_), Some(_)) => return Err("give Inline or Entrypoint, not both".to_string()),
            (None, None) => return Err("a Script needs Inline or Entrypoint".to_string()),
            (Some(_), None) => {
                if source.is_some()
                    || !include.is_empty()
                    || !exclude.is_empty()
                    || !files.is_empty()
                {
                    return Err("Source, Include and Exclude go with Entrypoint".to_string());
                }
                if working_directory
                    .as_deref()
                    .is_some_and(|dir| !is_absolute(dir))
                {
                    return Err(
                        "WorkingDirectory must be absolute for an Inline script".to_string()
                    );
                }
            }
            (None, Some(entrypoint)) => {
                files::check_path(entrypoint).map_err(|why| format!("Entrypoint {why}"))?;
                if let Some(dir) = working_directory
                    && !is_absolute(dir)
                    && dir != "."
                {
                    files::check_path(dir).map_err(|why| format!("WorkingDirectory {why}"))?;
                }
                for (path, file) in files {
                    files::check_path(path)?;
                    file.bytes().map_err(|why| format!("{path}: {why}"))?;
                }
                if let Some(dir) = working_directory
                    && !is_absolute(dir)
                    && dir != "."
                    && !files.is_empty()
                    && !files
                        .keys()
                        .any(|path| path.starts_with(&format!("{dir}/")))
                {
                    return Err(format!(
                        "WorkingDirectory {dir} holds no file of the script"
                    ));
                }
                if !files.is_empty() && !files.contains_key(entrypoint) {
                    return Err(format!("the content of Entrypoint {entrypoint} is missing"));
                }
            }
        }
        if r#ref.is_some() && source.is_none() {
            return Err("Ref goes with Source".to_string());
        }
        Ok(())
    }
}

pub(crate) fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || path.starts_with("\\\\")
        || (bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Interpreter {
    /// `sh -e`.
    Sh,
    /// `bash -e -o pipefail`.
    Bash,
    /// PowerShell 7.3+ (`pwsh`), stopping at the first error, failing
    /// native commands included.
    Pwsh,
    /// Windows PowerShell 5.1 (`powershell.exe`).
    PowerShell,
    /// `python3` (else `python`).
    Python,
    /// `cmd.exe`.
    Cmd,
    /// `<program> <script> <args>`: `!Other { Program: perl }`, a name on
    /// `PATH` or an absolute path.
    #[serde(rename_all = "PascalCase")]
    Other { program: String },
}

impl Interpreter {
    /// Why a script in this interpreter may go on after a failing line.
    pub fn warning(&self) -> Option<&'static str> {
        match self {
            Interpreter::PowerShell => Some(
                "Windows PowerShell 5.1 does not stop on a failing native command (check $LASTEXITCODE yourself); Pwsh (PowerShell 7.3+) does",
            ),
            Interpreter::Cmd => Some(
                "cmd.exe does not stop at a failing line: only the script's final exit code counts; Pwsh (PowerShell 7.3+) is recommended",
            ),
            Interpreter::Sh
            | Interpreter::Bash
            | Interpreter::Pwsh
            | Interpreter::Python
            | Interpreter::Other { program: _ } => None,
        }
    }

    pub(crate) fn extension(&self) -> &'static str {
        match self {
            Interpreter::Sh | Interpreter::Bash => ".sh",
            Interpreter::Pwsh | Interpreter::PowerShell => ".ps1",
            Interpreter::Python => ".py",
            Interpreter::Cmd => ".cmd",
            Interpreter::Other { program: _ } => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceAction {
    pub name: String,
    pub r#do: ServiceDo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ServiceDo {
    Start,
    Stop,
    Restart,
    Reload,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IisAppPoolAction {
    pub name: String,
    pub r#do: PoolDo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PoolDo {
    Start,
    Stop,
    /// Graceful: a new worker process takes over before the old one stops.
    Recycle,
    /// Stop (waiting until stopped), then start.
    Restart,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HttpAction {
    pub url: Parameter<String>,
    #[serde(default = "get", skip_serializing_if = "is_get")]
    pub method: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Parameter<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Parameter<String>>,
    /// Accepted statuses (default: 200 to 399).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status: Vec<u16>,
    /// No certificate check (labs only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure: bool,
}

fn get() -> String {
    "GET".to_string()
}

fn is_get(method: &String) -> bool {
    method == "GET"
}

impl RunbookAction {
    pub fn new(detail: ActionDetail) -> Self {
        Self {
            name: None,
            guide: None,
            r#become: Become::None,
            continue_on_error: false,
            timeout: None,
            detail,
        }
    }

    pub fn named(mut self, name: &str) -> Self {
        self.name = Some(name.to_string());
        self
    }

    pub fn with_guide(mut self, markdown: &str) -> Self {
        self.guide = Some(markdown.to_string());
        self
    }

    pub fn with_become(mut self, r#become: Become) -> Self {
        self.r#become = r#become;
        self
    }

    pub fn continue_on_error(mut self) -> Self {
        self.continue_on_error = true;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Its `Name`, else a description of what it does.
    pub fn name(&self) -> String {
        if let Some(name) = &self.name {
            return name.clone();
        }
        match &self.detail {
            ActionDetail::Script(script) => match (&script.entrypoint, &script.interpreter) {
                (Some(entrypoint), _) => entrypoint.clone(),
                (None, Interpreter::Other { program }) => format!("{program} script"),
                (None, interpreter) => format!("{interpreter:?} script"),
            },
            ActionDetail::Command(_) => "Command".to_string(),
            ActionDetail::Service(service) => format!("{:?} {}", service.r#do, service.name),
            ActionDetail::Http(http) => format!("{} {}", http.method, http.url),
            ActionDetail::IisAppPool(pool) => {
                format!("{:?} application pool {}", pool.r#do, pool.name)
            }
        }
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        if self.timeout.is_some_and(|t| t.is_zero()) {
            return Err("Timeout must be above zero".to_string());
        }
        match &self.detail {
            ActionDetail::Script(script) => script.check(),
            ActionDetail::Command(command) => match command.cmd() {
                Parameter::Clear(cmd) if cmd.trim().is_empty() => {
                    Err("a Command needs a Cmd".to_string())
                }
                Parameter::Clear(_) | Parameter::Secret(_) => Ok(()),
            },
            ActionDetail::Service(service) if service.name.trim().is_empty() => {
                Err("a Service action needs a Name".to_string())
            }
            ActionDetail::Service(_) => Ok(()),
            ActionDetail::IisAppPool(pool) if pool.name.trim().is_empty() => {
                Err("an IisAppPool action needs a Name".to_string())
            }
            ActionDetail::IisAppPool(_) => Ok(()),
            ActionDetail::Http(http) => {
                if let Parameter::Clear(url) = &http.url
                    && !(url.starts_with("http://") || url.starts_with("https://"))
                {
                    return Err(format!("Url must start with http:// or https://: {url}"));
                }
                if !http.method.chars().all(|c| c.is_ascii_uppercase()) || http.method.is_empty() {
                    return Err(format!(
                        "Method must be upper case letters: {}",
                        http.method
                    ));
                }
                if let Some(status) = http.status.iter().find(|s| !(100..=599).contains(*s)) {
                    return Err(format!("Status {status} is not an HTTP status"));
                }
                if let Some(name) = http.headers.keys().find(|name| {
                    name.is_empty()
                        || !name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                }) {
                    return Err(format!("invalid header name {name:?}"));
                }
                Ok(())
            }
        }
    }
}

impl ServiceAction {
    pub(crate) fn operation(&self, r#become: Become) -> Remediation {
        let name = self.name.clone();
        Remediation::Service(ServiceOperation::new(
            match self.r#do {
                ServiceDo::Start => ServiceInternalOperation::Start(name),
                ServiceDo::Stop => ServiceInternalOperation::Stop(name),
                ServiceDo::Restart => ServiceInternalOperation::Restart(name),
                ServiceDo::Reload => ServiceInternalOperation::Reload(name),
            },
            r#become,
        ))
    }
}

impl IisAppPoolAction {
    pub(crate) fn operation(&self) -> Remediation {
        let name = self.name.clone();
        Remediation::IisAppPool(IisAppPoolOperation::new(match self.r#do {
            PoolDo::Start => IisAppPoolInternalOperation::Start(name),
            PoolDo::Stop => IisAppPoolInternalOperation::Stop(name),
            PoolDo::Recycle => IisAppPoolInternalOperation::Recycle(name),
            PoolDo::Restart => IisAppPoolInternalOperation::Restart(name),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks() {
        let service = |name: &str| {
            RunbookAction::new(ActionDetail::Service(ServiceAction {
                name: name.to_string(),
                r#do: ServiceDo::Reload,
            }))
        };
        assert!(service(" ").check().is_err());
        assert_eq!(service("nginx").name(), "Reload nginx");
        assert!(matches!(
            ServiceAction {
                name: "nginx".into(),
                r#do: ServiceDo::Start
            }
            .operation(Become::Sudo),
            Remediation::Service(_)
        ));
        let recycle: RunbookAction = yaml_serde::from_str(
            "Detail: !IisAppPool { Name: '{{ inputs.pool }}', Do: Recycle }\n",
        )
        .unwrap();
        assert!(recycle.check().is_ok());
        assert_eq!(recycle.name(), "Recycle application pool {{ inputs.pool }}");
        let ActionDetail::IisAppPool(pool) = &recycle.detail else {
            panic!("{recycle:?}");
        };
        assert!(matches!(
            pool.operation(),
            Remediation::IisAppPool(IisAppPoolOperation {
                operation: IisAppPoolInternalOperation::Recycle(_)
            })
        ));
        let http: RunbookAction =
            yaml_serde::from_str("Detail: !Http { Url: 'ftp://x', Method: POST }\n").unwrap();
        assert!(http.check().is_err());
        let http: RunbookAction = yaml_serde::from_str(
            "Detail: !Http { Url: 'https://chat/hook', Method: POST, Headers: { Content-Type: application/json }, Body: '{}' }\n",
        )
        .unwrap();
        assert!(http.check().is_ok());
        assert!(Interpreter::Cmd.warning().is_some());
        assert!(Interpreter::Pwsh.warning().is_none());
    }
}
