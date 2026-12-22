//! `From: Runner` runbooks of a host reached through an agent (D65): the agent
//! hands them to the runner that sent its task, which decides from that task
//! what to run.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use crate::runbook::RunbookReport;

/// Runs the `From: Runner` runbooks of a host's run somewhere else (set with
/// [`crate::ManagedHost::delegate_runner_runbooks`]).
pub trait RunnerDelegate: Send + Sync {
    fn run(
        &self,
        request: RunnerRunbookRequest,
    ) -> Pin<Box<dyn Future<Output = RunbookReport> + Send + '_>>;
}

/// What the host asks for. It carries no authority: the runbook's
/// definition, its inputs and the host vars come from the task the runner
/// sent ([`crate::task::RegentTask::run_runner_runbook`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RunnerRunbookRequest {
    pub run_id: String,
    pub runbook: String,
    /// The attribute it remediates; `None` for a runbook task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<AttributeRef>,
    /// What the attribute's check found (the host's text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_output: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AttributeRef {
    /// Position in the desired state.
    pub index: usize,
    pub name: String,
}
