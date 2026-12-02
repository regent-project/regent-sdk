//! APT package management attribute
//!
//! This module provides the `AptDesiredState` type for managing Debian/Ubuntu packages
//! using the APT package manager.
//!
//! **Compatible OS:** Linux (Debian-based distributions: Debian, Ubuntu, etc.)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::package::apt::AptDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Install a package
//! let apache = AptDesiredState::package_present("apache2");
//!
//! // Remove a package
//! let nginx = AptDesiredState::package_absent("nginx");
//!
//! // Trigger a full system upgrade
//! let upgrade = AptDesiredState::full_system_upgrade();
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::apt(apache, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Apache2 package must be present
//!     Become: !Sudo
//!     Detail: !Apt
//!       Package: apache2
//!       State: Present
//! ```
//!
//! For a full system upgrade:
//!
//! ```yaml
//! Attributes:
//!   - Name: All packages must be up to date
//!     Become: !Sudo
//!     Detail: !Apt
//!       SystemUpToDate
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, LinuxFlavor, LinuxSpecifics, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, Timeout};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::attribute::package::PackageState;
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AptInternalOperation {
    Install(String),
    Remove(String),
    Upgrade,
}

impl std::fmt::Display for AptInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AptInternalOperation::Install(package) => write!(f, "install {}", package),
            AptInternalOperation::Remove(package) => write!(f, "remove {}", package),
            AptInternalOperation::Upgrade => write!(f, "upgrade"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all_fields = "PascalCase")]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AptDesiredState {
    /// Perform a full system upgrade (apt-get update && apt-get upgrade)
    SystemUpToDate,
    #[serde(untagged)]
    PackageState {
        package: String,
        state: PackageState,
    },
}

impl Timeout for AptDesiredState {
    fn default_timeout(&self) -> Duration {
        match self {
            Self::SystemUpToDate => Duration::from_secs(300),
            Self::PackageState {
                package: _,
                state: _,
            } => Duration::from_secs(60),
        }
    }
}

impl AptDesiredState {
    pub fn full_system_upgrade() -> AptDesiredState {
        AptDesiredState::SystemUpToDate
    }

    pub fn package_state(package: &str, state: PackageState) -> AptDesiredState {
        AptDesiredState::PackageState {
            package: package.to_string(),
            state,
        }
    }

    pub fn package_present(package: &str) -> AptDesiredState {
        AptDesiredState::PackageState {
            package: package.to_string(),
            state: PackageState::Present,
        }
    }

    pub fn package_absent(package: &str) -> AptDesiredState {
        AptDesiredState::PackageState {
            package: package.to_string(),
            state: PackageState::Absent,
        }
    }
}

impl Check for AptDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                ..
            }) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but APT is only supported on Debian-based Linux distributions",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for AptDesiredState {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        let apt_available = match transport
            .is_this_command_available("apt-get", &Become::None)
            .await
        {
            Ok(availability) => availability,
            Err(details) => {
                return Err(RegentError::FailedDryRunEvaluation(format!(
                    "{:?}",
                    details
                )));
            }
        };
        let dpkg_available = match transport
            .is_this_command_available("dpkg", &Become::None)
            .await
        {
            Ok(availability) => availability,
            Err(details) => {
                return Err(RegentError::FailedDryRunEvaluation(format!(
                    "{:?}",
                    details
                )));
            }
        };

        if !apt_available || !dpkg_available {
            return Err(RegentError::FailedDryRunEvaluation(
                "APT not working on this host. Is this really a debian-flavored linux distribution ?"
                    .to_string(),
            ));
        }

        let mut remediations: Vec<Remediation> = Vec::new();

        match &self {
            Self::SystemUpToDate => {
                // `apt-get -s -u upgrade` simulates an upgrade: every line
                // starting with "Inst" is a package that would be installed.
                match transport
                    .run_command("apt-get update -y && apt-get -s -u upgrade", &Become::None)
                    .await
                {
                    Ok(r) if r.return_code == 0 => {
                        if r.stdout.lines().any(|l| l.starts_with("Inst")) {
                            remediations.push(Remediation::Apt(AptOperation::from(
                                AptInternalOperation::Upgrade,
                                r#become.clone(),
                            )));
                        }
                    }
                    Ok(r) => {
                        return Err(RegentError::FailedDryRunEvaluation(format!(
                            "Unable to check available updates: {:?}",
                            r
                        )));
                    }
                    Err(e) => {
                        return Err(RegentError::FailedDryRunEvaluation(format!(
                            "Unable to check available updates: {:?}",
                            e
                        )));
                    }
                }
            }
            Self::PackageState {
                package,
                state: desired_state,
            } => {
                let package_is_currently_installed = is_package_installed(transport, package).await;

                match (package_is_currently_installed, desired_state) {
                    (true, PackageState::Present) => {}
                    (true, PackageState::Absent) => {
                        remediations.push(Remediation::Apt(AptOperation::from(
                            AptInternalOperation::Remove(package.clone()),
                            r#become.clone(),
                        )));
                    }
                    (false, PackageState::Present) => {
                        remediations.push(Remediation::Apt(AptOperation::from(
                            AptInternalOperation::Install(package.clone()),
                            r#become.clone(),
                        )));
                    }
                    (false, PackageState::Absent) => {}
                }
            }
        }

        if remediations.is_empty() {
            Ok(AttributeComplianceAssessment::Compliant)
        } else {
            Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(remediations)?,
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AptOperation {
    pub operation: AptInternalOperation,
    r#become: Become,
}

impl Check for AptOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                ..
            }) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but APT is only supported on Debian-based Linux distributions",
                incompatible_os_kind
            ))),
        }
    }
}

impl AptOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            AptInternalOperation::Install(package_name) => {
                format!("Install - {}", package_name)
            }
            AptInternalOperation::Remove(package_name) => {
                format!("Remove - {}", package_name)
            }
            AptInternalOperation::Upgrade => String::from("Upgrade"),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for AptOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        let (cmd, r#become, package_name) = match &self.operation {
            AptInternalOperation::Install(package_name) => (
                format!(
                    "DEBIAN_FRONTEND=noninteractive apt-get install -y {}",
                    package_name
                ),
                &self.r#become,
                Some(package_name.clone()),
            ),
            AptInternalOperation::Remove(package_name) => (
                format!(
                    "DEBIAN_FRONTEND=noninteractive apt-get remove --purge -y {}",
                    package_name
                ),
                &self.r#become,
                Some(package_name.clone()),
            ),
            AptInternalOperation::Upgrade => (
                "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y".to_string(),
                &self.r#become,
                None,
            ),
        };

        let cmd_result = transport.run_command(cmd.as_str(), r#become).await.unwrap();

        if cmd_result.return_code == 0 {
            if let Some(pkg_name) = &package_name {
                let verification_result = match &self.operation {
                    AptInternalOperation::Install(_) => {
                        is_package_installed(transport, pkg_name).await
                    }
                    AptInternalOperation::Remove(_) => {
                        !is_package_installed(transport, pkg_name).await
                    }
                    AptInternalOperation::Upgrade => {
                        // System-wide operation - no per-package post-verification
                        true
                    }
                };

                if verification_result {
                    Ok(InternalOperationOutcome::Success(None))
                } else {
                    Ok(InternalOperationOutcome::Failure(format!(
                        "Command succeeded but post-verification failed: package {} state does not match expected",
                        pkg_name
                    )))
                }
            } else {
                Ok(InternalOperationOutcome::Success(None))
            }
        } else {
            Ok(InternalOperationOutcome::Failure(format!(
                "RC : {}, STDOUT : {}, STDERR : {}",
                cmd_result.return_code, cmd_result.stdout, cmd_result.stderr
            )))
        }
    }
}

impl AptOperation {
    fn from(operation: AptInternalOperation, r#become: Become) -> AptOperation {
        AptOperation {
            operation,
            r#become,
        }
    }
}

async fn is_package_installed<Handler: Transport>(transport: &mut Handler, package: &str) -> bool {
    let test = transport
        .run_command(format!("dpkg -s {}", package).as_str(), &Become::None)
        .await
        .unwrap();

    test.return_code == 0
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn parsing_apt_module_block_from_yaml_str() {
        let raw_attributes = "---
- SystemUpToDate

- Package: apache2
  State: Present

- Package: apache2
  State: Absent
    ";

        let attributes: Vec<AptDesiredState> = yaml_serde::from_str(raw_attributes).unwrap();

        assert_eq!(attributes[0], AptDesiredState::SystemUpToDate);

        assert_eq!(
            attributes[1],
            AptDesiredState::PackageState {
                package: "apache2".to_string(),
                state: PackageState::Present
            }
        );

        assert_eq!(
            attributes[2],
            AptDesiredState::PackageState {
                package: "apache2".to_string(),
                state: PackageState::Absent
            }
        );
    }

    #[test]
    fn rejecting_incorrect_apt_module_block_from_yaml_str() {
        let raw_attribute = "---
Package: apache2
    ";
        assert!(yaml_serde::from_str::<AptDesiredState>(raw_attribute).is_err());

        let raw_attribute = "---
Package:
State: Absent
    ";
        assert!(yaml_serde::from_str::<AptDesiredState>(raw_attribute).is_err());

        let raw_attribute = "---
Package: apache2
State: Absent
unknown_key: unknown_value
    ";
        assert!(yaml_serde::from_str::<AptDesiredState>(raw_attribute).is_err());
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__package__apt.rs"]
mod proto_conv;
