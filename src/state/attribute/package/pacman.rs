//! Pacman package management attribute
//!
//! This module provides the `PacmanDesiredState` type for managing Arch Linux packages
//! using the pacman package manager.
//!
//! **Compatible OS:** Linux (Arch-based distributions)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::package::pacman::PacmanDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Install a package
//! let pkg = PacmanDesiredState::package_present("nginx");
//!
//! // Remove a package
//! let pkg = PacmanDesiredState::package_absent("nginx");
//!
//! // Trigger a full system upgrade
//! let upgrade = PacmanDesiredState::system_upgrade();
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::pacman(pkg, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Nginx package must be present
//!     Become: !Sudo
//!     Detail: !Pacman
//!       Package: nginx
//!       State: Present
//! ```
//!
//! For a full system upgrade:
//!
//! ```yaml
//! Attributes:
//!   - Name: System must be up to date
//!     Become: !Sudo
//!     Detail: !Pacman
//!       SystemUpgrade
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, LinuxFlavor, LinuxSpecifics, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::hosts::pool::{PoolCommand, PoolCommands};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::attribute::package::PackageState;
use crate::state::attribute::shared::query;
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PacmanInternalOperation {
    Install(String),
    Remove(String),
    Upgrade,
}

impl std::fmt::Display for PacmanInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PacmanInternalOperation::Install(package) => write!(f, "install {}", package),
            PacmanInternalOperation::Remove(package) => write!(f, "remove {}", package),
            PacmanInternalOperation::Upgrade => write!(f, "upgrade"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all_fields = "PascalCase")]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PacmanDesiredState {
    /// Perform a full system upgrade (pacman -Syu)
    SystemUpgrade,
    #[serde(untagged)]
    PackageState {
        package: String,
        state: PackageState,
    },
}

impl Timeout for PacmanDesiredState {
    fn default_timeout(&self) -> Duration {
        match self {
            Self::SystemUpgrade => Duration::from_secs(1800),
            Self::PackageState {
                package: _,
                state: _,
            } => Duration::from_secs(600),
        }
    }
}

/// Another package manager run (unattended upgrades, a timer) holds the
/// lock for a while.
impl RetryDelay for PacmanDesiredState {
    fn default_delay(&self) -> Duration {
        Duration::from_secs(10)
    }
}

impl PacmanDesiredState {
    pub fn system_upgrade() -> PacmanDesiredState {
        PacmanDesiredState::SystemUpgrade
    }

    pub fn package_state(package: &str, state: PackageState) -> PacmanDesiredState {
        PacmanDesiredState::PackageState {
            package: package.to_string(),
            state,
        }
    }

    pub fn package_present(package: &str) -> PacmanDesiredState {
        PacmanDesiredState::PackageState {
            package: package.to_string(),
            state: PackageState::Present,
        }
    }

    pub fn package_absent(package: &str) -> PacmanDesiredState {
        PacmanDesiredState::PackageState {
            package: package.to_string(),
            state: PackageState::Absent,
        }
    }
}

impl Check for PacmanDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Arch,
                ..
            }) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but Pacman is only supported on Arch Linux",
                incompatible_os_kind
            ))),
        }
    }
}

/// `SystemUpgrade` has nothing to read.
impl PoolCommands for PacmanDesiredState {
    fn pool_commands(&self, host_facts: &Option<HostFacts>, _become: &Become) -> Vec<PoolCommand> {
        if let Some(facts) = host_facts
            && self.check_host_compatibility(facts).is_err()
        {
            return Vec::new();
        }
        let mut commands = vec![PoolCommand::available("pacman", &Become::None)];
        match self {
            Self::SystemUpgrade => {}
            Self::PackageState { package, state: _ } => commands.push(PoolCommand::new(
                installed_check_command(package),
                &Become::None,
            )),
        }
        commands
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for PacmanDesiredState {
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

        if !transport
            .is_this_command_available("pacman", &Become::None)
            .await?
        {
            return Err(RegentError::FailedDryRunEvaluation(
                "Pacman not working on this host".to_string(),
            ));
        }

        let mut remediations: Vec<Remediation> = Vec::new();

        match &self {
            Self::SystemUpgrade => {
                // No cheap probe for pending upgrades - always remediate
                remediations.push(Remediation::Pacman(PacmanOperation::from(
                    PacmanInternalOperation::Upgrade,
                    r#become.clone(),
                )));
            }
            Self::PackageState {
                package,
                state: desired_state,
            } => {
                let package_is_currently_installed =
                    is_package_installed(transport, package).await?;

                match (package_is_currently_installed, desired_state) {
                    (true, PackageState::Present) => {}
                    (true, PackageState::Absent) => {
                        remediations.push(Remediation::Pacman(PacmanOperation::from(
                            PacmanInternalOperation::Remove(package.clone()),
                            r#become.clone(),
                        )));
                    }
                    (false, PackageState::Present) => {
                        remediations.push(Remediation::Pacman(PacmanOperation::from(
                            PacmanInternalOperation::Install(package.clone()),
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
pub struct PacmanOperation {
    pub operation: PacmanInternalOperation,
    r#become: Become,
}

impl Check for PacmanOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Arch,
                ..
            }) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but Pacman is only supported on Arch Linux",
                incompatible_os_kind
            ))),
        }
    }
}

impl PacmanOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            PacmanInternalOperation::Install(package_name) => {
                format!("Install - {}", package_name)
            }
            PacmanInternalOperation::Remove(package_name) => {
                format!("Remove - {}", package_name)
            }
            PacmanInternalOperation::Upgrade => String::from("Upgrade"),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for PacmanOperation {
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
            PacmanInternalOperation::Install(package_name) => (
                format!("pacman --noconfirm -S {}", package_name),
                &self.r#become,
                Some(package_name.clone()),
            ),
            PacmanInternalOperation::Remove(package_name) => (
                format!("pacman --noconfirm -R {}", package_name),
                &self.r#become,
                Some(package_name.clone()),
            ),
            PacmanInternalOperation::Upgrade => ("pacman -Syu".to_string(), &self.r#become, None),
        };

        let cmd_result = transport.run_command(cmd.as_str(), r#become).await?;

        if cmd_result.return_code == 0 {
            if let Some(pkg_name) = &package_name {
                let verification_result = match &self.operation {
                    PacmanInternalOperation::Install(_) => {
                        is_package_installed(transport, pkg_name).await?
                    }
                    PacmanInternalOperation::Remove(_) => {
                        !is_package_installed(transport, pkg_name).await?
                    }
                    PacmanInternalOperation::Upgrade => {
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

impl PacmanOperation {
    fn from(operation: PacmanInternalOperation, r#become: Become) -> PacmanOperation {
        PacmanOperation {
            operation,
            r#become,
        }
    }
}

fn installed_check_command(package: &str) -> String {
    format!("LC_ALL=en_US.UTF-8 pacman -Q -i {package}")
}

async fn is_package_installed<Handler: Transport>(
    transport: &mut Handler,
    package: &str,
) -> Result<bool, RegentError> {
    let test = query(transport, &installed_check_command(package), &Become::None).await?;
    Ok(test.return_code == 0)
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn parsing_pacman_module_block_from_yaml_str() {
        let raw_attributes = "---
- Package: apache
  State: Present

- Package: apache
  State: Absent

- SystemUpgrade
    ";

        let attributes: Vec<PacmanDesiredState> = yaml_serde::from_str(raw_attributes).unwrap();

        assert_eq!(
            attributes[0],
            PacmanDesiredState::PackageState {
                package: "apache".to_string(),
                state: PackageState::Present
            }
        );

        assert_eq!(
            attributes[1],
            PacmanDesiredState::PackageState {
                package: "apache".to_string(),
                state: PackageState::Absent
            }
        );

        assert_eq!(attributes[2], PacmanDesiredState::SystemUpgrade);
    }

    #[test]
    fn rejecting_incorrect_pacman_module_block_from_yaml_str() {
        let raw_attribute = "---
Package: apache
    ";
        assert!(yaml_serde::from_str::<PacmanDesiredState>(raw_attribute).is_err());

        let raw_attribute = "---
Package:
State: Absent
    ";
        assert!(yaml_serde::from_str::<PacmanDesiredState>(raw_attribute).is_err());

        let raw_attribute = "---
Package: apache
State: Absent
unknown_key: unknown_value
    ";
        assert!(yaml_serde::from_str::<PacmanDesiredState>(raw_attribute).is_err());
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__package__pacman.rs"]
mod proto_conv;
