//! What a runbook run did.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::runbook::RunFrom;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunbookReport {
    pub runbook: String,
    pub from: RunFrom,
    pub trigger: RunbookTrigger,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// The actions that ran, in order.
    pub actions: Vec<ActionReport>,
    /// 0 when it succeeded, else the failing action's (1 when it gave none).
    pub exit_code: i64,
    pub cancelled: bool,
    /// Why nothing ran (inputs refused, timed out before starting…).
    pub refused: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RunbookTrigger {
    /// The remediation of an attribute.
    Remediation { attribute: String },
    /// Run on its own.
    Direct,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionReport {
    /// Position in the runbook (from 0).
    pub index: usize,
    pub name: String,
    /// `None` when it could not run or did not end (see `error`).
    pub exit_code: Option<i64>,
    /// The end of each stream when it is long (secrets redacted).
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    /// It failed and `ContinueOnError` let the runbook go on.
    pub continued: bool,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
}

impl ActionReport {
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0)
    }
}

impl RunbookReport {
    /// A run that did not start, and why.
    pub fn refused(
        runbook: &str,
        from: RunFrom,
        trigger: RunbookTrigger,
        why: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            runbook: runbook.to_string(),
            from,
            trigger,
            started_at: now,
            finished_at: now,
            actions: Vec::new(),
            exit_code: 1,
            cancelled: false,
            refused: Some(why.into()),
        }
    }

    pub fn succeeded(&self) -> bool {
        self.exit_code == 0 && !self.cancelled && self.refused.is_none()
    }

    /// One line: `runbook <name> exited 0 (2 actions)`.
    pub fn summary(&self) -> String {
        if let Some(why) = &self.refused {
            return format!("runbook {} refused: {why}", self.runbook);
        }
        let mut summary = format!(
            "runbook {} exited {} ({} action{})",
            self.runbook,
            self.exit_code,
            self.actions.len(),
            if self.actions.len() == 1 { "" } else { "s" }
        );
        if let Some(failed) = self.actions.iter().rev().find(|a| !a.succeeded()) {
            let why = failed.error.clone().unwrap_or_else(|| {
                failed
                    .stderr
                    .lines()
                    .rev()
                    .find(|line| !line.trim().is_empty())
                    .unwrap_or("")
                    .to_string()
            });
            summary.push_str(&format!(
                "; {} {}{}",
                failed.name,
                if failed.continued {
                    "failed, continued"
                } else {
                    "failed"
                },
                if why.is_empty() {
                    String::new()
                } else {
                    format!(": {why}")
                }
            ));
        }
        if self.cancelled {
            summary.push_str("; cancelled");
        }
        summary
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/runbook__report.rs"]
mod proto_conv;
