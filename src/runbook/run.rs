//! Running a runbook's actions.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::Utc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
#[cfg(feature = "windows")]
use crate::hosts::facts::OsKind;
use crate::hosts::live::{LiveContext, LiveEvent};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::transports::{Transport, shell_quote};
use crate::runbook::script::{self, Target};
use crate::runbook::{
    ActionDetail, ActionReport, InputValue, Interpreter, Runbook, RunbookAction, RunbookReport,
    RunbookTrigger, input_value,
};
use crate::secrets::SecretProvidersPool;
use crate::secrets::redact::Redactor;
use crate::state::attribute::Remediation;

/// Kept of each output stream: its end.
const MAX_STREAM_BYTES: usize = 64 * 1024;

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
    Ok(Prepared {
        env,
        context_json: context.to_string(),
        template,
    })
}

fn render(text: &str, template: &tera::Context) -> Result<String, String> {
    if !text.contains("{{") && !text.contains("{%") {
        return Ok(text.to_string());
    }
    tera::Tera::one_off(text, template, false).map_err(|e| format!("template: {e}"))
}

/// The action with its keys rendered; a script's text only with `Render`.
fn rendered(action: &RunbookAction, template: &tera::Context) -> Result<RunbookAction, String> {
    let mut plain = action.clone();
    let mut kept_script = None;
    if let ActionDetail::Script(script) = &mut plain.detail {
        let text = script.inline.take();
        kept_script = if script.render {
            text.map(|text| render(&text, template)).transpose()?
        } else {
            text
        };
    }
    let serialized = serde_json::to_string(&plain).map_err(|e| e.to_string())?;
    let mut rendered: RunbookAction =
        serde_json::from_str(&render(&serialized, template)?).map_err(|e| e.to_string())?;
    if let ActionDetail::Script(script) = &mut rendered.detail {
        script.inline = kept_script;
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

async fn run_script<H: Transport>(
    transport: &mut H,
    target: Target,
    action: &RunbookAction,
    interpreter: Interpreter,
    text: &str,
    prepared: &Prepared,
) -> Ran {
    let command = match script::build(
        target,
        interpreter,
        text,
        &prepared.env,
        &prepared.context_json,
    ) {
        Ok(command) => command,
        Err(why) => return Ran::error(why),
    };
    let result = match target {
        Target::Posix => {
            transport
                .run_command(
                    &format!("sh -c {}", shell_quote(&command)),
                    &action.r#become,
                )
                .await
        }
        #[cfg(feature = "windows")]
        Target::Windows => crate::hosts::windows::run_powershell(transport, &command).await,
        #[cfg(not(feature = "windows"))]
        Target::Windows => Err(RegentError::AttributeError(
            "runbooks on Windows need regent-sdk's windows feature".to_string(),
        )),
    };
    match result {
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
    target: Target,
    action: &RunbookAction,
    prepared: &Prepared,
    host_facts: &Option<HostFacts>,
    secrets: &Option<SecretProvidersPool>,
    timeout: Duration,
) -> Ran {
    match &action.detail {
        ActionDetail::Script(script) => match &script.inline {
            Some(text) => {
                run_script(
                    transport,
                    target,
                    action,
                    script.interpreter,
                    text,
                    prepared,
                )
                .await
            }
            None => Ran::error("the script's File was not loaded (Runbook::from_file)"),
        },
        ActionDetail::Command(command) => {
            let cmd = match command.cmd().clone().inner_raw(secrets).await {
                Ok(cmd) => cmd,
                Err(e) => return Ran::error(e.to_string()),
            };
            let interpreter = match target {
                Target::Posix => Interpreter::Sh,
                Target::Windows => Interpreter::PowerShell,
            };
            run_script(transport, target, action, interpreter, &cmd, prepared).await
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
            let (interpreter, text) = script::http(target, http, &url, &headers, body.as_deref());
            run_script(transport, target, action, interpreter, &text, prepared).await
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
            match rendered(action, &prepared.template) {
                Ok(action) => match tokio::time::timeout(
                    limit,
                    run_action(
                        transport, target, &action, &prepared, host_facts, secrets, limit,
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
            "Detail: !Script { Interpreter: Bash, Inline: 'echo {{ host_id }} ${#a}' }\nName: 'fix {{ host_id }}'\n",
        )
        .unwrap();
        let plain = rendered(&action, &template).unwrap();
        assert_eq!(plain.name.as_deref(), Some("fix web-1"));
        let ActionDetail::Script(script) = &plain.detail else {
            panic!()
        };
        assert_eq!(script.inline.as_deref(), Some("echo {{ host_id }} ${#a}"));

        let action: RunbookAction = yaml_serde::from_str(
            "Detail: !Script { Interpreter: Bash, Render: true, Inline: 'echo {{ host_id }}' }\n",
        )
        .unwrap();
        let ActionDetail::Script(script) = rendered(&action, &template).unwrap().detail else {
            panic!()
        };
        assert_eq!(script.inline.as_deref(), Some("echo web-1"));
    }

    #[test]
    fn long_output_keeps_its_end() {
        let long = "x".repeat(MAX_STREAM_BYTES + 10) + "end";
        let kept = tail(&long);
        assert!(kept.starts_with("[13 bytes cut]"));
        assert!(kept.ends_with("end"));
    }
}
