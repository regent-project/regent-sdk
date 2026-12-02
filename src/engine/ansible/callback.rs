//! The callback plugin's events, and how a run's events become its outcome.

use serde::Deserialize;
use std::collections::HashMap;

use super::AnsibleTaskOperation;
use crate::engine::StepStatus;
use crate::error::RegentError;
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::secrets::redact::Redaction;
use crate::state::attribute::Remediation;
use crate::state::compliance::{Change, ManagedHostStatus};
use crate::task::Mode;

/// Written into each run's `callback_plugins/regent.py`.
pub(crate) const PLUGIN: &str = include_str!("regent_callback.py");

/// Written into each run's `strategy_plugins/regent.py`.
pub(crate) const STRATEGY: &str = include_str!("regent_strategy.py");

/// What prefixes the plugin's lines on stdout.
const PREFIX: &str = "REGENT-EVENT ";

#[derive(Deserialize, Debug, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(crate) enum Event {
    TaskStart {
        uuid: String,
        role: Option<String>,
        task: String,
        action: String,
    },
    Result(TaskResult),
    NoHosts,
    /// The strategy plugin skipped the remaining tasks after a cancellation.
    Cancelled,
    Stats {
        #[allow(dead_code)]
        hosts: HashMap<String, serde_json::Value>,
    },
}

#[derive(Deserialize, Debug, PartialEq)]
pub(crate) struct TaskResult {
    pub(crate) uuid: String,
    pub(crate) role: Option<String>,
    pub(crate) task: String,
    pub(crate) action: String,
    /// `ok`, `failed`, `skipped`, `unreachable`
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) changed: bool,
    #[serde(default)]
    pub(crate) ignore_errors: bool,
    #[serde(default)]
    pub(crate) no_log: bool,
    pub(crate) skip_reason: Option<String>,
    #[serde(default)]
    pub(crate) false_condition: bool,
    pub(crate) msg: Option<String>,
    pub(crate) args: Option<String>,
    pub(crate) diff: Option<String>,
}

/// A line of `ansible-playbook`'s stdout: an event, or anything else.
pub(crate) fn parse_line(line: &str) -> Option<Result<Event, String>> {
    let json = line.strip_prefix(PREFIX)?;
    Some(serde_json::from_str(json).map_err(|e| format!("{e}: {json}")))
}

/// `role : task` (Ansible's own form), or the task alone.
pub(crate) fn step_name(role: Option<&str>, task: &str) -> String {
    match role {
        Some(role) => format!("{role} : {task}"),
        None => task.to_string(),
    }
}

impl TaskResult {
    pub(crate) fn status(&self, mode: Mode) -> StepStatus {
        match self.kind.as_str() {
            "ok" if self.changed => match mode {
                Mode::Assess => StepStatus::WouldChange,
                Mode::Apply => StepStatus::Changed,
            },
            "ok" => StepStatus::Ok,
            "failed" if self.ignore_errors => StepStatus::FailedIgnored,
            "failed" => StepStatus::Failed,
            "unreachable" => StepStatus::Unreachable,
            // Check mode skips what it cannot check without changing the host
            // (command / shell, modules without check mode support), saying so
            // in the result's message; a condition gives a `skip_reason`.
            "skipped" if mode == Mode::Assess && self.skipped_by_check_mode() => {
                StepStatus::SkippedInCheck
            }
            _ => StepStatus::Skipped,
        }
    }

    fn skipped_by_check_mode(&self) -> bool {
        !self.false_condition
            && self
                .msg
                .as_deref()
                .is_some_and(|msg| msg.to_lowercase().contains("check mode"))
    }

    /// This result as a report's operation (text redacted, diff cropped).
    pub(crate) fn operation(
        &self,
        status: StepStatus,
        redaction: &Redaction,
        diff_max_bytes: usize,
    ) -> AnsibleTaskOperation {
        let hidden = self.no_log;
        AnsibleTaskOperation {
            role: self.role.clone(),
            task: self.task.clone(),
            module: self.action.clone(),
            args: if hidden {
                None
            } else {
                self.args.as_deref().map(|args| redaction.apply(args))
            },
            status,
            diff: if hidden {
                None
            } else {
                self.diff
                    .as_deref()
                    .map(|diff| crop(&redaction.apply(diff), diff_max_bytes))
            },
            message: self.msg.as_deref().map(|msg| redaction.apply(msg)),
        }
    }
}

/// `text` cut to at most `max` bytes (on a character boundary), saying so.
pub(crate) fn crop(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n… (cropped)", &text[..end])
}

pub(crate) struct Step {
    pub(crate) status: StepStatus,
    pub(crate) name: String,
    /// The operation, for statuses reported as changes.
    pub(crate) change: Option<Remediation>,
    pub(crate) outcome: Option<InternalOperationOutcome>,
}

impl Step {
    pub(crate) fn of(
        result: &TaskResult,
        mode: Mode,
        redaction: &Redaction,
        diff_max_bytes: usize,
    ) -> Step {
        let status = result.status(mode);
        let operation = result.operation(status, redaction, diff_max_bytes);
        let message = operation.message.clone();
        let details = message.clone().or_else(|| operation.diff.clone());
        let (reported, outcome) = match status {
            StepStatus::WouldChange => (true, None),
            StepStatus::Changed => (true, Some(InternalOperationOutcome::Success(details))),
            StepStatus::Failed | StepStatus::Unreachable => (
                true,
                Some(InternalOperationOutcome::Failure(
                    message.unwrap_or_else(|| "failed".to_string()),
                )),
            ),
            StepStatus::FailedIgnored => (
                false,
                Some(InternalOperationOutcome::AllowedFailure(
                    message.unwrap_or_else(|| "failed (ignored)".to_string()),
                )),
            ),
            StepStatus::Ok | StepStatus::Skipped | StepStatus::SkippedInCheck => (false, None),
        };
        Step {
            status,
            name: step_name(result.role.as_deref(), &result.task),
            change: reported.then_some(Remediation::Ansible(operation)),
            outcome,
        }
    }
}

#[derive(Default)]
pub(crate) struct Outcome {
    changes: Vec<Change>,
    would_change: Vec<Remediation>,
    unchecked: Vec<String>,
    failed: bool,
    unreachable: Option<String>,
    pub(crate) no_hosts: bool,
}

impl Outcome {
    pub(crate) fn add(&mut self, step: &Step) {
        match step.status {
            StepStatus::WouldChange => {
                if let Some(change) = &step.change {
                    self.would_change.push(change.clone());
                    self.changes.push(Change::from(change.clone(), None));
                }
            }
            StepStatus::Changed => {
                if let Some(change) = &step.change {
                    self.changes
                        .push(Change::from(change.clone(), step.outcome.clone()));
                }
            }
            StepStatus::Failed => {
                self.failed = true;
                if let Some(change) = &step.change {
                    self.changes
                        .push(Change::from(change.clone(), step.outcome.clone()));
                }
            }
            StepStatus::Unreachable => {
                if self.unreachable.is_none() {
                    let message = match &step.outcome {
                        Some(InternalOperationOutcome::Failure(message)) => message.clone(),
                        _ => "unreachable".to_string(),
                    };
                    self.unreachable = Some(message);
                }
            }
            StepStatus::SkippedInCheck => self.unchecked.push(step.name.clone()),
            StepStatus::Ok | StepStatus::Skipped | StepStatus::FailedIgnored => {}
        }
    }

    pub(crate) fn has_failures(&self) -> bool {
        self.failed || self.unreachable.is_some()
    }

    /// The run was cancelled: what it did (apply) or found (assessment) so far.
    pub(crate) fn cancelled(self) -> ManagedHostStatus {
        ManagedHostStatus::cancelled(self.changes)
    }

    pub(crate) fn finish(self, mode: Mode) -> Result<ManagedHostStatus, RegentError> {
        if let Some(message) = self.unreachable {
            return Err(RegentError::FailureToEstablishConnection(message));
        }
        if self.failed {
            return Ok(ManagedHostStatus::failed(self.changes).with_unchecked(self.unchecked));
        }
        Ok(match mode {
            Mode::Assess if !self.would_change.is_empty() => {
                ManagedHostStatus::non_compliant(self.would_change).with_unchecked(self.unchecked)
            }
            Mode::Assess if !self.unchecked.is_empty() => {
                ManagedHostStatus::partially_assessed(self.unchecked)
            }
            Mode::Apply if !self.changes.is_empty() => ManagedHostStatus::remediated(self.changes),
            _ => ManagedHostStatus::compliant(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(kind: &str, changed: bool, msg: Option<&str>) -> TaskResult {
        TaskResult {
            uuid: "u1".to_string(),
            role: Some("web".to_string()),
            task: "install nginx".to_string(),
            action: "ansible.builtin.apt".to_string(),
            kind: kind.to_string(),
            changed,
            ignore_errors: false,
            no_log: false,
            skip_reason: None,
            false_condition: false,
            msg: msg.map(str::to_string),
            args: Some(r#"{"name": "nginx", "password": "hunter2"}"#.to_string()),
            diff: None,
        }
    }

    fn run(mode: Mode, results: &[TaskResult]) -> Result<ManagedHostStatus, RegentError> {
        let mut outcome = Outcome::default();
        for result in results {
            outcome.add(&Step::of(result, mode, &Redaction::default(), 1024));
        }
        outcome.finish(mode)
    }

    #[test]
    fn parses_plugin_lines() {
        let line = r#"REGENT-EVENT {"action": "ansible.builtin.apt", "event": "task_start", "role": "web", "task": "install", "uuid": "u1"}"#;
        assert!(matches!(
            parse_line(line),
            Some(Ok(Event::TaskStart {
                uuid: _,
                role: Some(_),
                task: _,
                action: _,
            }))
        ));
        assert!(parse_line("[WARNING]: something").is_none());
        assert!(matches!(parse_line("REGENT-EVENT {"), Some(Err(_))));
    }

    #[test]
    fn statuses_depend_on_mode_and_skip_reason() {
        assert_eq!(
            result("ok", true, None).status(Mode::Assess),
            StepStatus::WouldChange
        );
        assert_eq!(
            result("ok", true, None).status(Mode::Apply),
            StepStatus::Changed
        );
        let in_check = result(
            "skipped",
            false,
            Some("Command would have run if not in check mode"),
        );
        assert_eq!(in_check.status(Mode::Assess), StepStatus::SkippedInCheck);
        let mut conditional = result("skipped", false, None);
        conditional.false_condition = true;
        conditional.skip_reason = Some("Conditional result was False".to_string());
        assert_eq!(conditional.status(Mode::Assess), StepStatus::Skipped);
    }

    #[test]
    fn assessment_outcomes() {
        assert!(
            run(Mode::Assess, &[result("ok", false, None)])
                .unwrap()
                .is_compliant()
        );

        let skipped = result(
            "skipped",
            false,
            Some("Command would have run if not in check mode"),
        );
        let status = run(Mode::Assess, &[result("ok", false, None), skipped]).unwrap();
        assert!(status.is_partially_assessed());
        assert_eq!(status.unchecked(), ["web : install nginx"]);

        let skipped = result("skipped", false, Some("skipped, running in check mode"));
        let status = run(Mode::Assess, &[result("ok", true, None), skipped]).unwrap();
        assert!(status.is_non_compliant());
        assert_eq!(status.all_remediations().len(), 1);
        assert_eq!(status.unchecked().len(), 1);
    }

    #[test]
    fn apply_outcomes() {
        let status = run(Mode::Apply, &[result("ok", true, Some("done"))]).unwrap();
        assert!(status.is_remediated());
        assert_eq!(status.changes().len(), 1);

        let status = run(
            Mode::Apply,
            &[
                result("ok", true, None),
                result("failed", false, Some("boom")),
            ],
        )
        .unwrap();
        assert!(status.is_failed());
        assert_eq!(status.changes().len(), 2);

        let mut ignored = result("failed", false, Some("meh"));
        ignored.ignore_errors = true;
        assert!(run(Mode::Apply, &[ignored]).unwrap().is_compliant());

        assert!(matches!(
            run(Mode::Apply, &[result("unreachable", false, Some("no route"))]),
            Err(RegentError::FailureToEstablishConnection(m)) if m == "no route"
        ));
    }

    #[test]
    fn operations_are_redacted_and_no_log_hides_details() {
        let redaction = Redaction::of(&["hunter2"]);
        let mut changed = result("ok", true, None);
        changed.diff = Some("-old\n+hunter2\n".to_string());
        let operation = changed.operation(StepStatus::Changed, &redaction, 1024);
        assert!(!operation.args.as_ref().unwrap().contains("hunter2"));
        assert!(!operation.diff.as_ref().unwrap().contains("hunter2"));

        changed.no_log = true;
        let operation = changed.operation(StepStatus::Changed, &redaction, 1024);
        assert!(operation.args.is_none() && operation.diff.is_none());
    }

    #[test]
    fn crop_keeps_char_boundaries() {
        assert_eq!(crop("abc", 10), "abc");
        assert!(crop("ééé", 3).starts_with("é"));
    }
}
