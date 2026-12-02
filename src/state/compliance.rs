use serde::{Deserialize, Serialize};

use crate::attribute::RemediationsList;
use crate::{hosts::managed_host::InternalOperationOutcome, state::attribute::Remediation};

#[derive(Serialize, Deserialize, Debug)]
pub struct ManagedHostStatus {
    pub state: HostStatus,
    changes: Option<Vec<Change>>,
}

impl ManagedHostStatus {
    pub fn compliant() -> Self {
        Self {
            state: HostStatus::Compliant,
            changes: None,
        }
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
        }
    }

    pub fn remediated(actions: Vec<Change>) -> Self {
        Self {
            state: HostStatus::Remediated,
            changes: Some(actions),
        }
    }

    pub fn failed(actions: Vec<Change>) -> Self {
        Self {
            state: HostStatus::Failed,
            changes: Some(actions),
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
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Change {
    remediation: Remediation,
    // result is Option since it can not have been tried yet
    result: Option<InternalOperationOutcome>,
}

impl Change {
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
