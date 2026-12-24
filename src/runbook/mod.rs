//! Runbooks (D63): actions run once per trigger, success = exit code.
//!
//! A desired state holds attributes only; a runbook holds actions only. An
//! attribute names a runbook to be its remediation (`Remediate: !Runbook`),
//! then the attribute's re-check decides whether it worked.
//!
//! ```yaml
//! Name: dump-then-recycle
//! From: Host                      # Host | Runner, mandatory
//! Inputs:
//!   pool: { Type: String }
//!   dump_dir: { Type: String, Default: 'D:\dumps' }
//! Timeout: 10m
//! Actions:
//!   - Name: dump
//!     ContinueOnError: true       # a hung app may make the dump fail
//!     Detail: !Script
//!       Interpreter: Pwsh         # Sh | Bash | Pwsh | PowerShell | Python | Cmd
//!       Entrypoint: scripts/dump.ps1   # or Inline: |
//!       Include: ['scripts/lib/**']    # files it needs, see [`files`]
//!       Args: ['-Pool', '{{ inputs.pool }}']
//!   - Name: restart
//!     Detail: !Service { Name: myapp, Do: Restart }
//! ```
//!
//! - **`From`** says where it runs: `Host` (through the host's transport,
//!   like attributes) or `Runner` (the machine running the SDK: load
//!   balancers, chat, monitoring APIs). Both take the host's exclusive lock.
//! - **Stops at the first failing action** (unless `ContinueOnError`), and
//!   inside a script at the first failing line where the interpreter allows
//!   it: `sh -e`, `bash -e -o pipefail`, Python's uncaught exceptions,
//!   `Pwsh` with `$ErrorActionPreference = 'Stop'` and
//!   `$PSNativeCommandUseErrorActionPreference`. `PowerShell` (5.1) does not
//!   stop on a failing native command, `Cmd` not at all: see
//!   [`Interpreter::warning`]. `StopOnError: false` on a `Script` runs it as
//!   written, for scripts made without this rule: its exit code decides.
//! - **Inputs** are typed (`String`, `Number`, `Bool`, `List`, `Secret`) and
//!   checked before anything runs.
//!
//! # The human part
//!
//! `Description`, `RunbookUrl` (an existing procedure, as Prometheus'
//! `runbook_url`) and `Guide` (Markdown, on the runbook and on each action)
//! document it next to its commands. They never run and are not sent with
//! tasks ([`Runbook::without_documentation`]).
//!
//! ```yaml
//! Name: recycle-myapp
//! Description: Recycle the application pool when the app hangs
//! RunbookUrl: https://wiki.example.com/myapp/hang
//! Guide: |
//!   **If it fails:** restart IIS, then call the application team.
//! From: Host
//! Actions:
//!   - Guide: Users lose their session here.
//!     Detail: !IisAppPool { Name: MyApp, Do: Recycle }
//! ```
//!
//! # What a script sees
//!
//! Environment variables (values quoted by the SDK, never rendered into the
//! script's text):
//!
//! | Variable | Value |
//! |---|---|
//! | `REGENT_HOST_ID`, `REGENT_RUNBOOK`, `REGENT_RUN_ID` | the host, the runbook, the run |
//! | `REGENT_MODE` | `Remediation` or `Direct` |
//! | `REGENT_INPUT_<NAME>` | each input (name upper-cased; lists as JSON, bools `true` / `false`) |
//! | `REGENT_VAR_<NAME>` | each host variable |
//! | `REGENT_ATTRIBUTE`, `REGENT_CHECK_OUTPUT` | for a remediation: the attribute and what its check found |
//! | `REGENT_CONTEXT_FILE` | a JSON file with all of the above, typed (deleted after the action) |
//! | `REGENT_RUN_DIR` | a directory shared by the run's actions, to pass files on (deleted at its end) |
//!
//! `Args` are given as they are, one element = one argument.
//!
//! ```sh
//! # Sh / Bash
//! echo "recycling $REGENT_INPUT_POOL on $REGENT_HOST_ID"
//! jq -r '.inputs.databases[]' "$REGENT_CONTEXT_FILE"
//! ```
//!
//! ```powershell
//! # Pwsh / PowerShell
//! $context = Get-Content -Raw -Encoding UTF8 $env:REGENT_CONTEXT_FILE | ConvertFrom-Json
//! Restart-WebAppPool -Name $env:REGENT_INPUT_POOL
//! $context.inputs.databases | ForEach-Object { Write-Output $_ }
//! ```
//!
//! ```python
//! # Python
//! import json, os
//! context = json.load(open(os.environ["REGENT_CONTEXT_FILE"]))
//! print(context["check_output"])
//! ```
//!
//! ```bat
//! rem Cmd: only the last exit code counts; !NAME! keeps `&` in a value inert
//! @echo off
//! setlocal EnableDelayedExpansion
//! "%windir%\System32\inetsrv\appcmd.exe" recycle apppool "!REGENT_INPUT_POOL!" || exit /b 1
//! ```
//!
//! Scripts, their files and the variables are written to a private temporary
//! directory of the target, deleted after the action; it can stay behind if
//! the connection is lost meanwhile. Root and the same user can read the
//! variables in the process environment while it runs.
//!
//! An `Entrypoint` starts in the root of its files (`WorkingDirectory` to
//! change it), an `Inline` script in the login directory.
//! `Render: true` on a `Script` renders it with Tera first (`host_id`,
//! `inputs`, host variables); the other action keys (`Cmd`, `Name`, `Url`…)
//! are always rendered, like attributes' parameters.

pub mod action;
pub mod delegate;
pub mod files;
pub mod history;
pub mod report;
pub(crate) mod run;
mod script;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::secrets::{SecretProvidersPool, SecretReference};
use crate::state::desired_state::Parameter;

pub use action::{
    ActionDetail, HttpAction, IisAppPoolAction, Interpreter, PoolDo, RunbookAction, ScriptAction,
    ServiceAction, ServiceDo,
};
pub use delegate::{AttributeRef, RunnerDelegate, RunnerRunbookRequest};
pub use files::ScriptFile;
pub use history::{LimitReached, RemediationCount, RemediationHistory};
pub use report::{ActionReport, RunbookReport, RunbookTrigger};

/// Default `Timeout` of a runbook.
pub const DEFAULT_RUNBOOK_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Runbook {
    pub name: String,
    /// What it does, in one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The procedure in an external documentation (wiki, Git…).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runbook_url: Option<String>,
    /// For people, in Markdown: when to use it, what to check, what to do if
    /// it fails. Never run nor rendered with Tera.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guide: Option<String>,
    /// Where it runs, mandatory.
    pub from: RunFrom,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<String, InputDecl>,
    /// The whole runbook's (default 10 min).
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub timeout: Option<Duration>,
    pub actions: Vec<RunbookAction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RunFrom {
    /// On the target host, through its transport.
    Host,
    /// On the machine running the SDK (a regency runner, regops, reg).
    Runner,
}

/// An input without a `Default` is required, as a CloudFormation parameter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", from = "WrittenInputDecl")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct InputDecl {
    pub r#type: InputType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<InputValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl InputDecl {
    pub fn is_required(&self) -> bool {
        self.default.is_none()
    }
}

/// `Required` (before 0.36.0) is accepted and ignored, so that stored
/// runbooks and those sent by an older regency stay readable.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct WrittenInputDecl {
    r#type: InputType,
    #[serde(default, rename = "Required")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    _required: Option<bool>,
    #[serde(default)]
    default: Option<InputValue>,
    #[serde(default)]
    description: Option<String>,
}

impl From<WrittenInputDecl> for InputDecl {
    fn from(written: WrittenInputDecl) -> Self {
        let WrittenInputDecl {
            r#type,
            _required: _,
            default,
            description,
        } = written;
        Self {
            r#type,
            default,
            description,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InputType {
    String,
    Number,
    Bool,
    /// A list of strings.
    List,
    /// A secret reference, resolved at run time (never stored resolved).
    Secret,
}

/// An input's value, as written in YAML (`pool: MyAppPool`, `count: 3`,
/// `dbs: [sales, stock]`, `password: { SecRef: …, Provider: … }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InputValue {
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<String>),
    Secret(SecretReference),
}

/// The remediation of an attribute by a runbook, as reported (would run, ran).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunbookOperation {
    pub runbook: String,
    pub inputs: BTreeMap<String, InputValue>,
    pub attribute: String,
    /// What the attribute's check found.
    pub check_output: Option<String>,
}

impl RunbookOperation {
    pub fn display(&self) -> String {
        format!("run runbook {}", self.runbook)
    }
}

/// `Remediate: !Runbook { Name, Inputs }` on an attribute.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunbookCall {
    pub name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<String, InputValue>,
}

impl RunbookCall {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            inputs: BTreeMap::new(),
        }
    }

    pub fn with_input(mut self, name: &str, value: InputValue) -> Self {
        self.inputs.insert(name.to_string(), value);
        self
    }
}

fn refuse<T>(runbook: &str, why: impl std::fmt::Display) -> Result<T, RegentError> {
    Err(RegentError::IncoherentDesiredState(format!(
        "runbook {runbook}: {why}"
    )))
}

fn valid_input_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl Runbook {
    pub fn from_yaml(raw_yaml: &str) -> Result<Self, RegentError> {
        let runbook: Runbook = yaml_serde::from_str(raw_yaml)
            .map_err(|e| RegentError::IncoherentDesiredState(format!("runbook: {e}")))?;
        runbook.check()?;
        Ok(runbook)
    }

    /// Read a runbook file and the files its scripts name (relative to the
    /// runbook's directory).
    pub fn from_file(path: &Path) -> Result<Self, RegentError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            RegentError::IncoherentDesiredState(format!("runbook {}: {e}", path.display()))
        })?;
        let mut runbook = Self::from_yaml(&raw)?;
        runbook.load_files(path.parent().unwrap_or(Path::new(".")))?;
        Ok(runbook)
    }

    /// Read each script's `Entrypoint` and the files it includes, relative
    /// to `base`. A `Source` is for a control plane: refused here.
    pub fn load_files(&mut self, base: &Path) -> Result<(), RegentError> {
        let name = self.name.clone();
        for script in self.scripts_mut() {
            let Some(entrypoint) = script.entrypoint.clone() else {
                continue;
            };
            if let Some(source) = &script.source {
                return refuse(
                    &name,
                    format!("script {entrypoint}: Source {source} is only known to regency"),
                );
            }
            files::read_local(base, &entrypoint, &script.include, &script.exclude)
                .and_then(|files| script.resolve(files))
                .or_else(|why| refuse(&name, format!("script {entrypoint}: {why}")))?;
        }
        Ok(())
    }

    /// What runs, without the text for people: what a task carries, and what
    /// to compare to know whether a runbook does something else.
    pub fn without_documentation(mut self) -> Self {
        self.description = None;
        self.runbook_url = None;
        self.guide = None;
        for decl in self.inputs.values_mut() {
            decl.description = None;
        }
        for action in &mut self.actions {
            action.guide = None;
        }
        self
    }

    pub fn scripts(&self) -> impl Iterator<Item = &ScriptAction> {
        self.actions
            .iter()
            .filter_map(|action| match &action.detail {
                ActionDetail::Script(script) => Some(script),
                _ => None,
            })
    }

    pub fn scripts_mut(&mut self) -> impl Iterator<Item = &mut ScriptAction> {
        self.actions
            .iter_mut()
            .filter_map(|action| match &mut action.detail {
                ActionDetail::Script(script) => Some(script),
                _ => None,
            })
    }

    /// Every script's content is there ([`ScriptAction::is_resolved`]).
    pub fn is_resolved(&self) -> bool {
        self.scripts().all(ScriptAction::is_resolved)
    }

    pub fn timeout(&self) -> Duration {
        self.timeout.unwrap_or(DEFAULT_RUNBOOK_TIMEOUT)
    }

    pub fn check(&self) -> Result<(), RegentError> {
        if self.name.trim().is_empty() {
            return refuse("(unnamed)", "a runbook needs a Name");
        }
        if self.actions.is_empty() {
            return refuse(&self.name, "no action");
        }
        if self.timeout.is_some_and(|t| t.is_zero()) {
            return refuse(&self.name, "Timeout must be above zero");
        }
        if let Some(url) = &self.runbook_url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return refuse(
                &self.name,
                format!("RunbookUrl must start with https:// or http://: {url}"),
            );
        }
        for (name, decl) in &self.inputs {
            if !valid_input_name(name) {
                return refuse(
                    &self.name,
                    format!(
                        "input {name:?}: letters, digits and _ only, not starting with a digit"
                    ),
                );
            }
            if let Some(default) = &decl.default {
                coerce(decl.r#type, default)
                    .map_err(|why| {
                        RegentError::IncoherentDesiredState(format!(
                            "runbook {}: input {name}: Default {why}",
                            self.name
                        ))
                    })
                    .map(|_| ())?;
            }
        }
        for (index, action) in self.actions.iter().enumerate() {
            action.check().map_err(|why| {
                RegentError::IncoherentDesiredState(format!(
                    "runbook {}: action {} ({}): {why}",
                    self.name,
                    index + 1,
                    action.name()
                ))
            })?;
        }
        let secrets = self
            .inputs
            .iter()
            .filter(|(_, decl)| decl.r#type == InputType::Secret);
        for (secret, _) in secrets {
            let named = format!("inputs.{secret}");
            let used = self.scripts().flat_map(|script| &script.args).any(|arg| {
                arg.match_indices(&named).any(|(at, _)| {
                    !arg[at + named.len()..]
                        .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
            });
            if used {
                return refuse(
                    &self.name,
                    format!(
                        "input {secret} is a Secret: not in Args (visible in ps), read ${} instead",
                        script::env_name("REGENT_INPUT_", secret)
                    ),
                );
            }
        }
        Ok(())
    }

    /// The inputs of a run: `given` checked against the declarations,
    /// defaults added. A wrong value refuses the run.
    pub fn resolve_inputs(
        &self,
        given: &BTreeMap<String, InputValue>,
    ) -> Result<BTreeMap<String, InputValue>, RegentError> {
        if let Some(unknown) = given.keys().find(|name| !self.inputs.contains_key(*name)) {
            return refuse(&self.name, format!("no input named {unknown}"));
        }
        let mut resolved = BTreeMap::new();
        for (name, decl) in &self.inputs {
            let Some(value) = given.get(name).or(decl.default.as_ref()) else {
                return refuse(&self.name, format!("input {name} is required"));
            };
            let value = coerce(decl.r#type, value).map_err(|why| {
                RegentError::IncoherentDesiredState(format!(
                    "runbook {}: input {name}: {why}",
                    self.name
                ))
            })?;
            resolved.insert(name.clone(), value);
        }
        Ok(resolved)
    }
}

/// `value` as an input of type `r#type`: numbers and bools given as text
/// (and the reverse for `String`) are converted.
fn coerce(r#type: InputType, value: &InputValue) -> Result<InputValue, String> {
    let wrong = || Err(format!("expected a {type:?}, got {value:?}", type = r#type));
    match (r#type, value) {
        (InputType::String, InputValue::Text(text)) => Ok(InputValue::Text(text.clone())),
        (InputType::String, InputValue::Number(number)) => {
            Ok(InputValue::Text(number_text(*number)))
        }
        (InputType::String, InputValue::Bool(flag)) => Ok(InputValue::Text(flag.to_string())),
        (InputType::Number, InputValue::Number(number)) => Ok(InputValue::Number(*number)),
        (InputType::Number, InputValue::Text(text)) => match text.trim().parse::<f64>() {
            Ok(number) if number.is_finite() => Ok(InputValue::Number(number)),
            _ => wrong(),
        },
        (InputType::Bool, InputValue::Bool(flag)) => Ok(InputValue::Bool(*flag)),
        (InputType::Bool, InputValue::Text(text)) => match text.as_str() {
            "true" => Ok(InputValue::Bool(true)),
            "false" => Ok(InputValue::Bool(false)),
            _ => wrong(),
        },
        (InputType::List, InputValue::List(items)) => Ok(InputValue::List(items.clone())),
        (InputType::Secret, InputValue::Secret(reference)) => {
            Ok(InputValue::Secret(reference.clone()))
        }
        (InputType::Secret, _) => Err("a Secret input takes a secret reference".to_string()),
        (_, InputValue::Secret(_)) => {
            Err("a secret reference needs an input of Type Secret".to_string())
        }
        _ => wrong(),
    }
}

/// Integers without a decimal part (`3`, not `3.0`).
pub(crate) fn number_text(number: f64) -> String {
    if number.fract() == 0.0 && number.abs() < 1e15 {
        format!("{}", number as i64)
    } else {
        number.to_string()
    }
}

fn number_json(number: f64) -> serde_json::Value {
    if number.fract() == 0.0 && number.abs() < 1e15 {
        serde_json::Value::from(number as i64)
    } else {
        serde_json::Number::from_f64(number)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null)
    }
}

/// An input's value for the environment and the context file; secrets are
/// resolved here.
pub(crate) async fn input_value(
    value: &InputValue,
    secrets: &Option<SecretProvidersPool>,
) -> Result<(String, serde_json::Value), RegentError> {
    Ok(match value {
        InputValue::Bool(flag) => (flag.to_string(), serde_json::Value::Bool(*flag)),
        InputValue::Number(number) => (number_text(*number), number_json(*number)),
        InputValue::Text(text) => (text.clone(), serde_json::Value::String(text.clone())),
        InputValue::List(items) => (
            serde_json::to_string(items).unwrap_or_default(),
            serde_json::Value::from(items.clone()),
        ),
        InputValue::Secret(reference) => {
            let raw = Parameter::<String>::Secret(reference.clone())
                .inner_raw(secrets)
                .await?;
            (raw.clone(), serde_json::Value::String(raw))
        }
    })
}

/// The runbooks a host's runs may call, by name.
pub(crate) fn find<'a>(runbooks: &'a [Runbook], name: &str) -> Option<&'a Runbook> {
    runbooks.iter().find(|runbook| runbook.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = r#"
Name: dump-then-restart
From: Host
Inputs:
  pool: { Type: String }
  retries: { Type: Number, Default: 2 }
  verbose: { Type: Bool, Default: false }
  dbs: { Type: List, Default: [sales, stock] }
Timeout: 5m
Actions:
  - Name: dump
    ContinueOnError: true
    Detail: !Script
      Interpreter: Bash
      Inline: |
        echo "$REGENT_INPUT_POOL"
  - Detail: !Service { Name: myapp, Do: Restart }
"#;

    #[test]
    fn yaml_form() {
        let runbook = Runbook::from_yaml(YAML).unwrap();
        assert_eq!(runbook.from, RunFrom::Host);
        assert_eq!(runbook.timeout(), Duration::from_secs(300));
        assert_eq!(runbook.actions.len(), 2);
        assert_eq!(runbook.actions[1].name(), "Restart myapp");
        let again: Runbook =
            yaml_serde::from_str(&yaml_serde::to_string(&runbook).unwrap()).unwrap();
        assert_eq!(again, runbook);
    }

    #[test]
    fn an_input_without_default_is_required() {
        let runbook = Runbook::from_yaml(
            "Name: x\nFrom: Host\nInputs:\n  a: { Type: String }\n  b: { Type: String, Required: false }\n  c: { Type: String, Default: z }\nActions:\n  - Detail: !Command { Cmd: 'true' }\n",
        )
        .unwrap();
        let given = |names: &[&str]| {
            names
                .iter()
                .map(|n| (n.to_string(), InputValue::Text("v".into())))
                .collect::<BTreeMap<_, _>>()
        };
        assert!(runbook.resolve_inputs(&given(&["a"])).is_err());
        assert!(runbook.resolve_inputs(&given(&["b"])).is_err());
        let resolved = runbook.resolve_inputs(&given(&["a", "b"])).unwrap();
        assert_eq!(resolved["c"], InputValue::Text("z".into()));
        assert!(
            !yaml_serde::to_string(&runbook)
                .unwrap()
                .contains("Required")
        );
    }

    #[test]
    fn from_is_mandatory() {
        assert!(
            Runbook::from_yaml("Name: x\nActions:\n  - Detail: !Command { Cmd: 'true' }\n")
                .is_err()
        );
        assert!(
            Runbook::from_yaml(
                "Name: x\nFrom: Runner\nActions:\n  - Detail: !Command { Cmd: 'true' }\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn inputs_are_typed() {
        let runbook = Runbook::from_yaml(YAML).unwrap();
        let given = |pairs: &[(&str, InputValue)]| -> BTreeMap<String, InputValue> {
            pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.clone()))
                .collect()
        };
        let resolved = runbook
            .resolve_inputs(&given(&[("pool", InputValue::Text("MyPool".into()))]))
            .unwrap();
        assert_eq!(resolved["retries"], InputValue::Number(2.0));
        assert_eq!(resolved["verbose"], InputValue::Bool(false));
        assert_eq!(
            resolved["dbs"],
            InputValue::List(vec!["sales".into(), "stock".into()])
        );

        assert!(runbook.resolve_inputs(&given(&[])).is_err());
        assert!(
            runbook
                .resolve_inputs(&given(&[
                    ("pool", InputValue::Text("p".into())),
                    ("retries", InputValue::Text("many".into()))
                ]))
                .is_err()
        );
        assert!(
            runbook
                .resolve_inputs(&given(&[
                    ("pool", InputValue::Text("p".into())),
                    ("other", InputValue::Text("x".into()))
                ]))
                .is_err()
        );
        let numeric_pool = runbook
            .resolve_inputs(&given(&[("pool", InputValue::Number(3.0))]))
            .unwrap();
        assert_eq!(numeric_pool["pool"], InputValue::Text("3".into()));
    }

    #[test]
    fn checks() {
        let bad_input = YAML.replace("pool: {", "my-pool: {");
        assert!(Runbook::from_yaml(&bad_input).is_err());
        let bad_default = YAML.replace("Default: 2", "Default: two");
        assert!(Runbook::from_yaml(&bad_default).is_err());
        assert!(Runbook::from_yaml("Name: x\nFrom: Host\nActions: []\n").is_err());
        assert!(
            Runbook::from_yaml(
                "Name: x\nFrom: Host\nActions:\n  - Detail: !Script { Interpreter: Sh }\n"
            )
            .is_err()
        );
    }

    #[test]
    fn documentation_is_for_people_only() {
        let documented = "Name: x\nDescription: d\nRunbookUrl: https://wiki/x\nGuide: '**{{ no }}**'\nFrom: Host\nInputs:\n  a: { Type: String, Description: i }\nActions:\n  - Guide: careful\n    Detail: !Command { Cmd: 'true' }\n";
        let runbook = Runbook::from_yaml(documented).unwrap();
        assert_eq!(runbook.guide.as_deref(), Some("**{{ no }}**"));
        assert_eq!(runbook.actions[0].guide.as_deref(), Some("careful"));
        let plain = Runbook::from_yaml(
            "Name: x\nFrom: Host\nInputs:\n  a: { Type: String }\nActions:\n  - Detail: !Command { Cmd: 'true' }\n",
        )
        .unwrap();
        assert_ne!(runbook, plain);
        assert_eq!(runbook.without_documentation(), plain);
        assert!(
            Runbook::from_yaml(&documented.replace("https://wiki/x", "javascript:alert(1)"))
                .is_err()
        );
        assert!(
            Runbook::from_yaml("Name: x\nFrom: Host\nGuide: only text\nActions: []\n").is_err()
        );
    }

    #[test]
    fn script_keys_are_checked() {
        let script = |keys: &str| {
            Runbook::from_yaml(&format!(
                "Name: x\nFrom: Host\nInputs:\n  key: {{ Type: Secret }}\n  key_id: {{ Type: String }}\nActions:\n  - Detail: !Script {{ {keys} }}\n"
            ))
        };
        for good in [
            "Interpreter: Bash, Source: infra, Ref: v2, Entrypoint: tools/a.sh, Include: ['lib/**']",
            "Interpreter: !Other { Program: perl }, Entrypoint: a.pl, WorkingDirectory: lib",
            "Interpreter: Sh, Inline: 'true', Args: ['{{ inputs.key_id }}'], StopOnError: false",
            "Interpreter: Sh, Inline: 'true', WorkingDirectory: /srv",
        ] {
            let runbook = script(good).unwrap();
            let again: Runbook =
                yaml_serde::from_str(&yaml_serde::to_string(&runbook).unwrap()).unwrap();
            assert_eq!(again, runbook, "{good}");
        }
        for bad in [
            "Interpreter: Bash, Entrypoint: ../a.sh",
            "Interpreter: Bash, Entrypoint: a.sh, Inline: 'true'",
            "Interpreter: Bash, Entrypoint: a.sh, Ref: v2",
            "Interpreter: Bash, Inline: 'true', Include: ['lib/**']",
            "Interpreter: Bash, Inline: 'true', WorkingDirectory: lib",
            "Interpreter: !Other { Program: '' }, Inline: 'true'",
            "Interpreter: Sh, Inline: 'true', Args: ['{{ inputs.key }}']",
            "Interpreter: Bash, File: a.sh",
        ] {
            assert!(script(bad).is_err(), "{bad}");
        }
        let unresolved = script("Interpreter: Bash, Source: infra, Entrypoint: a.sh").unwrap();
        assert!(!unresolved.is_resolved());
        assert!(unresolved.clone().load_files(Path::new(".")).is_err());
    }

    #[test]
    fn script_files_are_read() {
        let dir = std::env::temp_dir().join(format!("regent-runbook-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        std::fs::write(dir.join("scripts/fix.sh"), "echo fixed\n").unwrap();
        std::fs::write(
            dir.join("fix.yaml"),
            "Name: fix\nFrom: Host\nActions:\n  - Detail: !Script { Interpreter: Sh, Entrypoint: scripts/fix.sh }\n",
        )
        .unwrap();
        let runbook = Runbook::from_file(&dir.join("fix.yaml")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let ActionDetail::Script(script) = &runbook.actions[0].detail else {
            panic!("{runbook:?}");
        };
        assert_eq!(script.files["scripts/fix.sh"].text(), Some("echo fixed\n"));
        assert!(runbook.is_resolved());
        let sent: Runbook =
            serde_json::from_str(&serde_json::to_string(&runbook).unwrap()).unwrap();
        assert_eq!(sent, runbook);
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/runbook.rs"]
mod proto_conv;
