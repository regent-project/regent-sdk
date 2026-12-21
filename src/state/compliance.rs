use serde::{Deserialize, Serialize};

use crate::attribute::RemediationsList;
use crate::hosts::live::AttributeVerdict;
use crate::runbook::{LimitReached, RemediationHistory, RunbookReport};
use crate::{hosts::managed_host::InternalOperationOutcome, state::attribute::Remediation};

#[derive(Serialize, Deserialize, Debug)]
pub struct ManagedHostStatus {
    pub state: HostStatus,
    changes: Option<Vec<Change>>,
    /// Steps an assessment could not check (see [`HostStatus::PartiallyAssessed`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unchecked: Vec<String>,
    /// Attributes an Apply remediated or left non-compliant, with what
    /// happened to them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attributes: Vec<AttributeReport>,
    /// The remediation failure counts after an Apply (see
    /// [`crate::runbook::history`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remediation_history: Option<RemediationHistory>,
    /// The runbook a runbook task ran (see [`crate::task::RegentTask::runbook`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runbook: Option<RunbookReport>,
}

impl ManagedHostStatus {
    pub fn compliant() -> Self {
        Self {
            state: HostStatus::Compliant,
            changes: None,
            unchecked: Vec::new(),
            attributes: Vec::new(),
            remediation_history: None,
            runbook: None,
        }
    }

    /// An assessment found nothing to change but could not check every step
    /// (`unchecked`, e.g. Ansible tasks check mode skips); never compliant.
    pub fn partially_assessed(unchecked: Vec<String>) -> Self {
        Self {
            state: HostStatus::PartiallyAssessed,
            changes: None,
            unchecked,
            attributes: Vec::new(),
            remediation_history: None,
            runbook: None,
        }
    }

    /// Add the steps the run could not check (e.g. a non-compliant Ansible
    /// assessment that also skipped tasks in check mode).
    pub fn with_unchecked(mut self, unchecked: Vec<String>) -> Self {
        self.unchecked = unchecked;
        self
    }

    pub fn with_attributes(mut self, attributes: Vec<AttributeReport>) -> Self {
        self.attributes = attributes;
        self
    }

    pub fn attributes(&self) -> &[AttributeReport] {
        &self.attributes
    }

    pub fn with_remediation_history(mut self, history: RemediationHistory) -> Self {
        self.remediation_history = Some(history);
        self
    }

    pub fn with_runbook(mut self, report: RunbookReport) -> Self {
        self.runbook = Some(report);
        self
    }

    /// The report of a runbook task's runbook.
    pub fn runbook(&self) -> Option<&RunbookReport> {
        self.runbook.as_ref()
    }

    /// The counts to give the next Apply (`None` for an Assess).
    pub fn remediation_history(&self) -> Option<&RemediationHistory> {
        self.remediation_history.as_ref()
    }

    pub fn non_compliant(remediations: Vec<Remediation>) -> Self {
        Self {
            state: HostStatus::NonCompliant,
            changes: Some(
                remediations
                    .into_iter()
                    .map(|remediation| Change::from(remediation, None))
                    .collect(),
            ),
            unchecked: Vec::new(),
            attributes: Vec::new(),
            remediation_history: None,
            runbook: None,
        }
    }

    pub fn remediated(actions: Vec<Change>) -> Self {
        Self {
            state: HostStatus::Remediated,
            changes: Some(actions),
            unchecked: Vec::new(),
            attributes: Vec::new(),
            remediation_history: None,
            runbook: None,
        }
    }

    pub fn failed(actions: Vec<Change>) -> Self {
        Self {
            state: HostStatus::Failed,
            changes: Some(actions),
            unchecked: Vec::new(),
            attributes: Vec::new(),
            remediation_history: None,
            runbook: None,
        }
    }

    /// An Apply that failed nothing but left an attribute non-compliant
    /// (a check without remediation), with the changes it made.
    pub fn left_non_compliant(actions: Vec<Change>) -> Self {
        Self {
            state: HostStatus::NonCompliant,
            changes: Some(actions),
            unchecked: Vec::new(),
            attributes: Vec::new(),
            remediation_history: None,
            runbook: None,
        }
    }

    /// The run was cancelled through its cancellation token (see
    /// [`crate::task::RegentTask::run_with_cancellation`]).
    ///
    /// `actions` are, for a remediation, the actions performed before the abort (the
    /// action in progress always completes first); for an assessment, the
    /// remediations found before the abort (not applied).
    pub fn cancelled(actions: Vec<Change>) -> Self {
        Self {
            state: HostStatus::Cancelled,
            changes: Some(actions),
            unchecked: Vec::new(),
            attributes: Vec::new(),
            remediation_history: None,
            runbook: None,
        }
    }

    pub fn is_compliant(&self) -> bool {
        matches!(self.state, HostStatus::Compliant)
    }

    pub fn is_non_compliant(&self) -> bool {
        matches!(self.state, HostStatus::NonCompliant)
    }

    pub fn is_remediated(&self) -> bool {
        matches!(self.state, HostStatus::Remediated)
    }

    pub fn is_failed(&self) -> bool {
        matches!(self.state, HostStatus::Failed)
    }

    /// The run was cancelled before completion; see [`ManagedHostStatus::cancelled`].
    pub fn is_cancelled(&self) -> bool {
        matches!(self.state, HostStatus::Cancelled)
    }

    pub fn is_partially_assessed(&self) -> bool {
        matches!(self.state, HostStatus::PartiallyAssessed)
    }

    /// The steps the run could not check (names), empty for the embedded engine.
    pub fn unchecked(&self) -> &[String] {
        &self.unchecked
    }

    pub fn all_remediations(&self) -> Vec<Remediation> {
        // TODO : improve this by returning Option or Result
        if let None = self.changes {
            return Vec::new();
        }

        let all_remediations: Vec<Remediation> = match self.changes.as_ref() {
            Some(actions) => actions
                .iter()
                .filter_map(|action| match &action.remediation {
                    Remediation::None(_) => None,
                    _ => Some(action.remediation.clone()),
                })
                .collect(),
            None => Vec::new(),
        };

        all_remediations
    }

    pub fn changes(&self) -> Vec<(Remediation, InternalOperationOutcome)> {
        // TODO : improve this by returning Option or Result
        match &self.changes {
            None => {
                return Vec::new();
            }
            Some(actions) => {
                let mut changes: Vec<(Remediation, InternalOperationOutcome)> = Vec::new();

                for action in actions {
                    match &action.result {
                        Some(result) => {
                            changes.push((action.remediation.clone(), result.clone()));
                        }
                        None => {
                            break;
                        }
                    }
                }
                changes
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum HostStatus {
    Compliant,
    NonCompliant,
    Failed,
    Remediated,
    /// The run was stopped through its cancellation token before completing.
    Cancelled,
    /// An assessment found nothing to change, but some steps could not be
    /// checked (listed in [`ManagedHostStatus::unchecked`]): e.g. Ansible's check
    /// mode skips `command` / `shell` tasks. Never compliant; ranks between
    /// `Compliant` and `NonCompliant`. The embedded engine never reports it.
    PartiallyAssessed,
}

/// An attribute an Apply remediated or left non-compliant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttributeReport {
    /// Position of the attribute in the desired state.
    pub index: usize,
    pub name: String,
    /// What the re-check found; `None` when it did not run (`Recheck: false`,
    /// a failed remediation, a cancelled run, nothing remediated).
    pub recheck: Option<AttributeVerdict>,
    /// What its check found when it was not compliant (a check's failure,
    /// the remediations a runbook replaced).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_output: Option<String>,
    /// The runbook that remediated it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runbook: Option<RunbookReport>,
    /// Not remediated: its remediation failed too many times in a row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_limit_reached: Option<LimitReached>,
    /// Not remediated, and why (a `From: Runner` runbook where no runner
    /// exists).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

impl AttributeReport {
    pub fn new(index: usize, name: String) -> Self {
        Self {
            index,
            name,
            recheck: None,
            check_output: None,
            runbook: None,
            remediation_limit_reached: None,
            refused: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Change {
    remediation: Remediation,
    // result is Option since it can not have been tried yet
    result: Option<InternalOperationOutcome>,
}

impl Change {
    /// The remediation (or would-be remediation, for an assessment).
    pub fn remediation(&self) -> &Remediation {
        &self.remediation
    }

    /// Its result; `None` when it was not tried (assessment).
    pub fn result(&self) -> Option<&InternalOperationOutcome> {
        self.result.as_ref()
    }

    pub fn from(remediation: Remediation, result: Option<InternalOperationOutcome>) -> Self {
        Self {
            remediation,
            result,
        }
    }
}

#[derive(Debug, Clone)]
pub enum AttributeComplianceAssessment {
    /// The attribute assesses the host as fully compliant.
    Compliant,
    /// The attribute knows the host is not compliant but can act on it if asked.
    NonCompliant(RemediationsList),
    /// The attribute knows the host is not compliant but can't do anything about it (out of scope of the attribute, unsupported case).
    NonCompliantFatal(String),
}

impl AttributeComplianceAssessment {
    pub fn remediations(&self) -> Vec<&Remediation> {
        match self {
            AttributeComplianceAssessment::Compliant => Vec::new(),
            AttributeComplianceAssessment::NonCompliant(remediations) => {
                remediations.iter().collect()
            }
            AttributeComplianceAssessment::NonCompliantFatal(_) => Vec::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AttributeComplianceResult {
    status: AttributeComplianceStatus,
    details: Option<Vec<(Remediation, InternalOperationOutcome)>>,
}

impl AttributeComplianceResult {
    pub fn from(
        status: AttributeComplianceStatus,
        details: Option<Vec<(Remediation, InternalOperationOutcome)>>,
    ) -> Self {
        AttributeComplianceResult { status, details }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum AttributeComplianceStatus {
    Compliant,
    Remediated,
    NonCompliant,
    NonCompliantFatal(String),
    Failed,
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/state__compliance.rs"]
mod proto_conv;
