//! Running a runbook's actions.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::Utc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::RegentError;
use crate::hosts::command::CommandResult;
use crate::hosts::facts::HostFacts;
#[cfg(feature = "windows")]
use crate::hosts::facts::OsKind;
use crate::hosts::live::{LiveContext, LiveEvent};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::privilege::Become;
use crate::hosts::transports::{Transport, shell_quote};
use crate::runbook::script::{self, Script, Target};
use crate::runbook::{
    ActionDetail, ActionReport, InputValue, Interpreter, Runbook, RunbookAction, RunbookReport,
    RunbookTrigger, ScriptFile, input_value,
};
use crate::secrets::SecretProvidersPool;
use crate::secrets::redact::Redactor;
use crate::state::attribute::Remediation;

/// Kept of each output stream: its end.
const MAX_STREAM_BYTES: usize = 64 * 1024;

const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Invocation<'a> {
    pub runbook: &'a Runbook,
    pub inputs: &'a BTreeMap<String, InputValue>,
    pub trigger: RunbookTrigger,
    pub check_output: Option<String>,
    pub host_id: &'a str,
    pub run_id: &'a str,
    pub vars: &'a BTreeMap<String, String>,
    /// The host's template context.
    pub template: &'a tera::Context,
    /// The attribute it remediates, for the live view.
    pub attribute_index: Option<usize>,
}

/// Where a `From: Host` runbook runs, from the host's facts.
pub(crate) fn host_target(host_facts: &Option<HostFacts>) -> Target {
    #[cfg(feature = "windows")]
    if let Some(facts) = host_facts
        && matches!(facts.os_kind(), OsKind::Windows(_))
    {
        return Target::Windows;
    }
    #[cfg(not(feature = "windows"))]
    let _ = host_facts;
    Target::Posix
}

/// Where a `From: Runner` runbook runs: this machine.
pub(crate) fn runner_target() -> Target {
    if cfg!(windows) {
        Target::Windows
    } else {
        Target::Posix
    }
}

fn tail(text: &str) -> String {
    if text.len() <= MAX_STREAM_BYTES {
        return text.to_string();
    }
    let mut start = text.len() - MAX_STREAM_BYTES;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!("[{start} bytes cut]\n{}", &text[start..])
}

struct Prepared {
    env: Vec<(String, String)>,
    context_json: String,
    template: tera::Context,
    /// Without the `Secret` inputs: arguments show in `ps`.
    args_template: tera::Context,
}

async fn prepare(
    invocation: &Invocation<'_>,
    inputs: &BTreeMap<String, InputValue>,
    secrets: &Option<SecretProvidersPool>,
) -> Result<Prepared, RegentError> {
    let mode = match &invocation.trigger {
        RunbookTrigger::Remediation { attribute: _ } => "Remediation",
        RunbookTrigger::Direct => "Direct",
    };
    let mut env = vec![
        ("REGENT_HOST_ID".to_string(), invocation.host_id.to_string()),
        (
            "REGENT_RUNBOOK".to_string(),
            invocation.runbook.name.clone(),
        ),
        ("REGENT_RUN_ID".to_string(), invocation.run_id.to_string()),
        ("REGENT_MODE".to_string(), mode.to_string()),
    ];
    let mut json_inputs = serde_json::Map::new();
    for (name, value) in inputs {
        let (text, json) = input_value(value, secrets).await?;
        env.push((script::env_name("REGENT_INPUT_", name), text));
        json_inputs.insert(name.clone(), json);
    }
    for (name, value) in invocation.vars {
        env.push((script::env_name("REGENT_VAR_", name), value.clone()));
    }
    let attribute = match &invocation.trigger {
        RunbookTrigger::Remediation { attribute } => {
            env.push(("REGENT_ATTRIBUTE".to_string(), attribute.clone()));
            Some(attribute.clone())
        }
        RunbookTrigger::Direct => None,
    };
    if let Some(output) = &invocation.check_output {
        env.push(("REGENT_CHECK_OUTPUT".to_string(), output.clone()));
    }
    let context = serde_json::json!({
        "host_id": invocation.host_id,
        "runbook": invocation.runbook.name,
        "run_id": invocation.run_id,
        "mode": mode,
        "inputs": json_inputs,
        "vars": invocation.vars,
        "attribute": attribute,
        "check_output": invocation.check_output,
    });
    let mut template = invocation.template.clone();
    template.insert("host_id", invocation.host_id);
    template.insert("inputs", &json_inputs);
    let mut args_template = template.clone();
    json_inputs.retain(|name, _| !matches!(inputs.get(name), Some(InputValue::Secret(_))));
    args_template.insert("inputs", &json_inputs);
    Ok(Prepared {
        env,
        context_json: context.to_string(),
        template,
        args_template,
    })
}

fn render(text: &str, template: &tera::Context) -> Result<String, String> {
    if !text.contains("{{") && !text.contains("{%") {
        return Ok(text.to_string());
    }
    tera::Tera::one_off(text, template, false).map_err(|e| format!("template: {e}"))
}

fn render_keys(value: &mut serde_json::Value, template: &tera::Context) -> Result<(), String> {
    match value {
        serde_json::Value::String(text) => *text = render(text, template)?,
        serde_json::Value::Array(items) => {
            for item in items {
                render_keys(item, template)?;
            }
        }
        serde_json::Value::Object(entries) => {
            for item in entries.values_mut() {
                render_keys(item, template)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

/// The action with its keys rendered; a script's text only with `Render`.
fn rendered(
    action: &RunbookAction,
    template: &tera::Context,
    args_template: &tera::Context,
) -> Result<RunbookAction, String> {
    let mut plain = action.clone();
    let guide = plain.guide.take();
    let mut script_parts = None;
    if let ActionDetail::Script(script) = &mut plain.detail {
        let mut inline = script.inline.take();
        let mut files = std::mem::take(&mut script.files);
        if script.render {
            inline = inline.map(|text| render(&text, template)).transpose()?;
            if let Some(entrypoint) = &script.entrypoint
                && let Some(file) = files.get_mut(entrypoint)
            {
                let text = file.text().ok_or("Render: the script is not text")?;
                *file = ScriptFile::new(render(text, template)?.into_bytes(), file.is_executable());
            }
        }
        let args = std::mem::take(&mut script.args)
            .iter()
            .map(|arg| render(arg, args_template))
            .collect::<Result<Vec<_>, _>>()?;
        script_parts = Some((inline, files, args));
    }
    let mut keys = serde_json::to_value(&plain).map_err(|e| e.to_string())?;
    render_keys(&mut keys, template)?;
    let mut rendered: RunbookAction = serde_json::from_value(keys).map_err(|e| e.to_string())?;
    rendered.guide = guide;
    if let (ActionDetail::Script(script), Some((inline, files, args))) =
        (&mut rendered.detail, script_parts)
    {
        script.inline = inline;
        script.files = files;
        script.args = args;
    }
    Ok(rendered)
}

struct Ran {
    exit_code: Option<i64>,
    stdout: String,
    stderr: String,
    error: Option<String>,
}

impl Ran {
    fn error(error: impl Into<String>) -> Self {
        Self {
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(error.into()),
        }
    }
}

/// Run `command` (`sh`, or a PowerShell script) on `target`.
async fn execute<H: Transport>(
    transport: &mut H,
    target: Target,
    command: &str,
    r#become: &Become,
) -> Result<CommandResult, RegentError> {
    match target {
        Target::Posix => {
            transport
                .run_command(&format!("sh -c {}", shell_quote(command)), r#become)
                .await
        }
        #[cfg(feature = "windows")]
        Target::Windows => crate::hosts::windows::run_powershell(transport, command).await,
        #[cfg(not(feature = "windows"))]
        Target::Windows => Err(RegentError::AttributeError(
            "runbooks on Windows need regent-sdk's windows feature".to_string(),
        )),
    }
}

/// The temporary directories of a run on its target, one per user it acts
/// as: root never runs a file the login user could change.
struct RunDirs {
    target: Target,
    dirs: Vec<(Become, String)>,
    scripts: usize,
}

impl RunDirs {
    fn new(target: Target) -> Self {
        Self {
            target,
            dirs: Vec::new(),
            scripts: 0,
        }
    }

    async fn dir<H: Transport>(
        &mut self,
        transport: &mut H,
        r#become: &Become,
    ) -> Result<String, String> {
        let r#become = match self.target {
            Target::Posix => r#become.clone(),
            Target::Windows => Become::None,
        };
        if let Some((_, dir)) = self.dirs.iter().find(|(user, _)| *user == r#become) {
            return Ok(dir.clone());
        }
        let result = execute(transport, self.target, script::open(self.target), &r#become)
            .await
            .map_err(|e| e.to_string())?;
        let dir = Some(&result)
            .filter(|result| result.return_code == 0)
            .and_then(|result| script::opened(&result.stdout))
            .ok_or_else(|| {
                format!(
                    "no temporary directory: {} {}",
                    result.stdout.trim(),
                    result.stderr.trim()
                )
            })?;
        self.dirs.push((r#become, dir.clone()));
        Ok(dir)
    }

    /// Write what `script` needs; the command running it.
    async fn prepare<H: Transport>(
        &mut self,
        transport: &mut H,
        r#become: &Become,
        script: &Script<'_>,
        prepared: &Prepared,
    ) -> Result<String, String> {
        // the shared directory belongs to the login user, root may use it
        let separator = match self.target {
            Target::Posix => '/',
            Target::Windows => '\\',
        };
        let shared = self.dir(transport, &Become::None).await?;
        let base = self.dir(transport, r#become).await?;
        let mut env = prepared.env.clone();
        env.push((
            "REGENT_RUN_DIR".to_string(),
            format!("{shared}{separator}shared"),
        ));
        self.scripts += 1;
        let plan = script::plan(
            self.target,
            &format!("{base}{separator}{}", self.scripts),
            script,
            &env,
            &prepared.context_json,
        )?;
        match self.target {
            Target::Posix => {
                for command in script::posix_writes(&plan.files) {
                    let result = execute(transport, self.target, &command, r#become)
                        .await
                        .map_err(|e| e.to_string())?;
                    if result.return_code != 0 {
                        return Err(format!(
                            "cannot write the script's files: {} {}",
                            result.stdout.trim(),
                            result.stderr.trim()
                        ));
                    }
                }
            }
            Target::Windows => write_windows(transport, &plan.files).await?,
        }
        Ok(plan.command)
    }

    async fn close<H: Transport>(&mut self, transport: &mut H) {
        transport.show_commands(false);
        // root's first: it may have written in the shared directory
        while let Some((r#become, dir)) = self
            .dirs
            .iter()
            .position(|(r#become, _)| *r#become != Become::None)
            .map(|at| self.dirs.remove(at))
            .or_else(|| self.dirs.pop())
        {
            let mut command = script::close(self.target, &dir);
            if r#become != Become::None {
                for (_, other) in &self.dirs {
                    command = format!("{command}\n{}", script::close(self.target, other));
                }
            }
            let closed = tokio::time::timeout(
                CLOSE_TIMEOUT,
                execute(transport, self.target, &command, &r#become),
            )
            .await;
            if !matches!(closed, Ok(Ok(_))) {
                tracing::warn!(dir, "runbook directory not deleted");
            }
        }
        transport.show_commands(true);
    }
}

#[cfg(feature = "windows")]
async fn write_windows<H: Transport>(
    transport: &mut H,
    files: &[script::Planned],
) -> Result<(), String> {
    let parents: std::collections::BTreeSet<&str> = files
        .iter()
        .filter_map(|file| file.path.rsplit_once('\\').map(|(parent, _)| parent))
        .collect();
    for parent in parents {
        let command = format!(
            "New-Item -ItemType Directory -Force -Path {} | Out-Null",
            crate::hosts::windows::ps_quote(parent)
        );
        let result = execute(transport, Target::Windows, &command, &Become::None)
            .await
            .map_err(|e| e.to_string())?;
        if result.return_code != 0 {
            return Err(format!("{parent}: {}", result.stderr.trim()));
        }
    }
    for file in files {
        crate::hosts::windows::write_file(transport, &file.path, &file.content).await?;
    }
    Ok(())
}

#[cfg(not(feature = "windows"))]
async fn write_windows<H: Transport>(
    _transport: &mut H,
    _files: &[script::Planned],
) -> Result<(), String> {
    Err("runbooks on Windows need regent-sdk's windows feature".to_string())
}

async fn run_script<H: Transport>(
    transport: &mut H,
    dirs: &mut RunDirs,
    r#become: &Become,
    script: &Script<'_>,
    prepared: &Prepared,
) -> Ran {
    transport.show_commands(false);
    let command = dirs.prepare(transport, r#become, script, prepared).await;
    transport.show_commands(true);
    let command = match command {
        Ok(command) => command,
        Err(why) => return Ran::error(why),
    };
    transport.describe_next_command(script.describe());
    match execute(transport, dirs.target, &command, r#become).await {
        Ok(result) => Ran {
            exit_code: Some(result.return_code),
            stdout: result.stdout,
            stderr: result.stderr,
            error: None,
        },
        Err(e) => Ran::error(e.to_string()),
    }
}

async fn run_action<H: Transport>(
    transport: &mut H,
    dirs: &mut RunDirs,
    action: &RunbookAction,
    prepared: &Prepared,
    host_facts: &Option<HostFacts>,
    secrets: &Option<SecretProvidersPool>,
    timeout: Duration,
) -> Ran {
    match &action.detail {
        ActionDetail::Script(script) => match Script::of(script) {
            Ok(script) => run_script(transport, dirs, &action.r#become, &script, prepared).await,
            Err(why) => Ran::error(why),
        },
        ActionDetail::Command(command) => {
            let cmd = match command.cmd().clone().inner_raw(secrets).await {
                Ok(cmd) => cmd,
                Err(e) => return Ran::error(e.to_string()),
            };
            let interpreter = match dirs.target {
                Target::Posix => Interpreter::Sh,
                Target::Windows => Interpreter::PowerShell,
            };
            let script = Script::inline(&interpreter, &cmd);
            run_script(transport, dirs, &action.r#become, &script, prepared).await
        }
        ActionDetail::Http(http) => {
            let url = match http.url.clone().inner_raw(secrets).await {
                Ok(url) => url,
                Err(e) => return Ran::error(e.to_string()),
            };
            let mut headers = Vec::new();
            for (name, value) in &http.headers {
                match value.clone().inner_raw(secrets).await {
                    Ok(value) => headers.push((name.clone(), value)),
                    Err(e) => return Ran::error(e.to_string()),
                }
            }
            let body = match &http.body {
                Some(body) => match body.clone().inner_raw(secrets).await {
                    Ok(body) => Some(body),
                    Err(e) => return Ran::error(e.to_string()),
                },
                None => None,
            };
            let (interpreter, text) =
                script::http(dirs.target, http, &url, &headers, body.as_deref());
            let script = Script::inline(&interpreter, &text);
            run_script(transport, dirs, &action.r#become, &script, prepared).await
        }
        ActionDetail::Service(service) => {
            operate(
                transport,
                service.operation(action.r#become.clone()),
                host_facts,
                secrets,
                timeout,
            )
            .await
        }
        ActionDetail::IisAppPool(pool) => {
            operate(transport, pool.operation(), host_facts, secrets, timeout).await
        }
    }
}

async fn operate<H: Transport>(
    transport: &mut H,
    operation: Remediation,
    host_facts: &Option<HostFacts>,
    secrets: &Option<SecretProvidersPool>,
    timeout: Duration,
) -> Ran {
    match operation
        .apply_desired_state(transport, host_facts, secrets, timeout)
        .await
    {
        Ok(InternalOperationOutcome::Success(details)) => Ran {
            exit_code: Some(0),
            stdout: details.unwrap_or_default(),
            stderr: String::new(),
            error: None,
        },
        Ok(InternalOperationOutcome::Failure(details))
        | Ok(InternalOperationOutcome::AllowedFailure(details)) => Ran {
            exit_code: Some(1),
            stdout: String::new(),
            stderr: details,
            error: None,
        },
        Err(e) => Ran::error(e.to_string()),
    }
}

/// Run `invocation`'s runbook through `transport` (already the right one
/// for its `From`); every failure is in the report.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run<H: Transport>(
    invocation: Invocation<'_>,
    transport: &mut H,
    target: Target,
    host_facts: &Option<HostFacts>,
    secrets: &Option<SecretProvidersPool>,
    live: Option<&LiveContext>,
    redactor: &Redactor,
    cancel: &CancellationToken,
) -> RunbookReport {
    let emit = |event| {
        if let Some(live) = live {
            live.emit(event);
        }
    };
    let runbook = invocation.runbook;
    let started_at = Utc::now();
    let started = Instant::now();
    emit(LiveEvent::RunbookStarted {
        attribute: invocation.attribute_index,
        runbook: runbook.name.clone(),
        from: runbook.from,
    });
    let mut report = RunbookReport {
        runbook: runbook.name.clone(),
        from: runbook.from,
        trigger: invocation.trigger.clone(),
        started_at,
        finished_at: started_at,
        actions: Vec::new(),
        exit_code: 0,
        cancelled: false,
        refused: None,
    };
    let prepared = match runbook.resolve_inputs(invocation.inputs) {
        Ok(inputs) => prepare(&invocation, &inputs, secrets).await,
        Err(e) => Err(e),
    };
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(e) => {
            report.refused = Some(redactor.snapshot().await.apply(&e.to_string()));
            report.exit_code = 1;
            report.finished_at = Utc::now();
            emit(LiveEvent::RunbookFinished { exit_code: 1 });
            return report;
        }
    };

    let mut dirs = RunDirs::new(target);
    for (index, action) in runbook.actions.iter().enumerate() {
        if cancel.is_cancelled() {
            report.cancelled = true;
            break;
        }
        let name = action.name();
        let action_started = Utc::now();
        emit(LiveEvent::RunbookActionStarted {
            action: index,
            name: name.clone(),
        });
        let left = runbook.timeout().saturating_sub(started.elapsed());
        let limit = action.timeout.map_or(left, |own| own.min(left));
        let ran = if limit.is_zero() {
            Ran::error(format!(
                "the runbook's Timeout ({}) was reached",
                humantime_serde::re::humantime::format_duration(runbook.timeout())
            ))
        } else {
            match rendered(action, &prepared.template, &prepared.args_template) {
                Ok(action) => match tokio::time::timeout(
                    limit,
                    run_action(
                        transport, &mut dirs, &action, &prepared, host_facts, secrets, limit,
                    ),
                )
                .await
                {
                    Ok(ran) => ran,
                    Err(_) => Ran::error(match action.timeout {
                        Some(own) if own <= left => format!(
                            "timed out after {} (the action's Timeout)",
                            humantime_serde::re::humantime::format_duration(own)
                        ),
                        Some(_) | None => format!(
                            "timed out: the runbook's Timeout ({}) was reached",
                            humantime_serde::re::humantime::format_duration(runbook.timeout())
                        ),
                    }),
                },
                Err(why) => Ran::error(why),
            }
        };
        let redaction = redactor.snapshot().await;
        let succeeded = ran.exit_code == Some(0);
        let continued = !succeeded && action.continue_on_error;
        emit(LiveEvent::RunbookActionFinished {
            action: index,
            exit_code: ran.exit_code,
            continued,
        });
        report.actions.push(ActionReport {
            index,
            name,
            exit_code: ran.exit_code,
            stdout: tail(&redaction.apply(&ran.stdout)),
            stderr: tail(&redaction.apply(&ran.stderr)),
            error: ran.error.map(|e| redaction.apply(&e)),
            continued,
            started_at: action_started,
            finished_at: Utc::now(),
        });
        if !succeeded && !continued {
            report.exit_code = match ran.exit_code {
                Some(0) | None => 1,
                Some(code) => code,
            };
            break;
        }
    }
    dirs.close(transport).await;
    if report.cancelled && report.exit_code == 0 {
        report.exit_code = 1;
    }
    report.finished_at = Utc::now();
    emit(LiveEvent::RunbookFinished {
        exit_code: report.exit_code,
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_rendered_scripts_only_on_request() {
        let mut template = tera::Context::new();
        template.insert("host_id", "web-1");
        let action: RunbookAction = yaml_serde::from_str(
            "Detail: !Script { Interpreter: Bash, Inline: 'echo {{ host_id }} ${#a}' }\nName: 'fix {{ host_id }}'\nGuide: 'see {{ this }}'\n",
        )
        .unwrap();
        let plain = rendered(&action, &template, &template).unwrap();
        assert_eq!(plain.name.as_deref(), Some("fix web-1"));
        assert_eq!(plain.guide.as_deref(), Some("see {{ this }}"));
        let ActionDetail::Script(script) = &plain.detail else {
            panic!()
        };
        assert_eq!(script.inline.as_deref(), Some("echo {{ host_id }} ${#a}"));

        let action: RunbookAction = yaml_serde::from_str(
            "Detail: !Script { Interpreter: Bash, Render: true, Inline: 'echo {{ host_id }}' }\n",
        )
        .unwrap();
        let ActionDetail::Script(script) = rendered(&action, &template, &template).unwrap().detail
        else {
            panic!()
        };
        assert_eq!(script.inline.as_deref(), Some("echo web-1"));
    }

    #[test]
    fn rendered_values_stay_values() {
        let mut template = tera::Context::new();
        template.insert("dir", r#"D:\dumps","ContinueOnError":true,"x":"it's"#);
        let action: RunbookAction =
            yaml_serde::from_str("Detail: !Command { Cmd: 'dir {{ dir }}' }\n").unwrap();
        let plain = rendered(&action, &template, &template).unwrap();
        assert!(!plain.continue_on_error);
        let ActionDetail::Command(command) = &plain.detail else {
            panic!()
        };
        assert_eq!(
            command.cmd().to_string(),
            r#"dir D:\dumps","ContinueOnError":true,"x":"it's"#
        );
    }

    #[test]
    fn long_output_keeps_its_end() {
        let long = "x".repeat(MAX_STREAM_BYTES + 10) + "end";
        let kept = tail(&long);
        assert!(kept.starts_with("[13 bytes cut]"));
        assert!(kept.ends_with("end"));
    }
}
