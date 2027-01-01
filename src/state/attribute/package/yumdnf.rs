//! YUM/DNF package management attribute
//!
//! This module provides the `YumDnfDesiredState` type for managing RHEL/CentOS/Fedora
//! packages using the YUM or DNF package manager.
//!
//! **Compatible OS:** Linux (Fedora, CentOS, RHEL-based distributions)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::package::yumdnf::YumDnfDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Install httpd package
//! let httpd = YumDnfDesiredState::package_present("httpd");
//!
//! // Remove a package
//! let nginx = YumDnfDesiredState::package_absent("nginx");
//!
//! // Trigger a full system upgrade
//! let upgrade = YumDnfDesiredState::full_system_upgrade();
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::yumdnf(httpd, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Httpd package must be present
//!     Become: !Sudo
//!     Detail: !YumDnf
//!       Package: httpd
//!       State: Present
//! ```
//!
//! For a full system upgrade:
//!
//! ```yaml
//! Attributes:
//!   - Name: All packages must be up to date
//!     Become: !Sudo
//!     Detail: !YumDnf
//!       SystemUpToDate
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
use crate::state::attribute::container::container_spec::quoted_command;
use crate::state::attribute::package::PackageState;
use crate::state::attribute::shared::query;
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum YumDnfInternalOperation {
    Install(String),
    Remove(String),
    Upgrade,
}

impl std::fmt::Display for YumDnfInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            YumDnfInternalOperation::Install(package) => write!(f, "install {}", package),
            YumDnfInternalOperation::Remove(package) => write!(f, "remove {}", package),
            YumDnfInternalOperation::Upgrade => write!(f, "upgrade"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all_fields = "PascalCase")]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum YumDnfDesiredState {
    /// Perform a full system upgrade (dnf/yum update)
    SystemUpToDate,
    #[serde(untagged)]
    PackageState {
        package: String,
        state: PackageState,
    },
}

impl Timeout for YumDnfDesiredState {
    fn default_timeout(&self) -> Duration {
        match self {
            Self::SystemUpToDate => Duration::from_secs(1800),
            Self::PackageState {
                package: _,
                state: _,
            } => Duration::from_secs(600),
        }
    }
}

/// Another package manager run (unattended upgrades, a timer) holds the
/// lock for a while.
impl RetryDelay for YumDnfDesiredState {
    fn default_delay(&self) -> Duration {
        Duration::from_secs(10)
    }
}

impl YumDnfDesiredState {
    pub fn full_system_upgrade() -> YumDnfDesiredState {
        YumDnfDesiredState::SystemUpToDate
    }

    pub fn package_state(package: &str, state: PackageState) -> YumDnfDesiredState {
        YumDnfDesiredState::PackageState {
            package: package.to_string(),
            state,
        }
    }

    pub fn package_present(package: &str) -> YumDnfDesiredState {
        YumDnfDesiredState::PackageState {
            package: package.to_string(),
            state: PackageState::Present,
        }
    }

    pub fn package_absent(package: &str) -> YumDnfDesiredState {
        YumDnfDesiredState::PackageState {
            package: package.to_string(),
            state: PackageState::Absent,
        }
    }
}

impl Check for YumDnfDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Fedora,
                ..
            }) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but YUM/DNF is only supported on Fedora/CentOS/RHEL Linux",
                incompatible_os_kind
            ))),
        }
    }
}

/// `SystemUpToDate` has nothing to read.
impl PoolCommands for YumDnfDesiredState {
    fn pool_commands(&self, host_facts: &Option<HostFacts>, _become: &Become) -> Vec<PoolCommand> {
        if let Some(facts) = host_facts
            && self.check_host_compatibility(facts).is_err()
        {
            return Vec::new();
        }
        let mut commands = vec![
            PoolCommand::available("dnf", &Become::None),
            PoolCommand::available("yum", &Become::None),
        ];
        match self {
            Self::SystemUpToDate => {}
            Self::PackageState { package, state } => commands.push(PoolCommand::new(
                installed_check_command(package, state),
                &Become::None,
            )),
        }
        commands
    }
}

#[allow(unused_assignments)]
impl<Handler: Transport> AssessCompliance<Handler> for YumDnfDesiredState {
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

        let package_manager: RedHatFlavoredPackageManager = if transport
            .is_this_command_available("dnf", &Become::None)
            .await?
        {
            RedHatFlavoredPackageManager::Dnf
        } else if transport
            .is_this_command_available("yum", &Become::None)
            .await?
        {
            RedHatFlavoredPackageManager::Yum
        } else {
            return Err(RegentError::FailedDryRunEvaluation(
                "Neither YUM nor DNF work on this host".to_string(),
            ));
        };

        let mut remediations: Vec<Remediation> = Vec::new();

        match &self {
            Self::SystemUpToDate => {
                // No cheap probe for pending upgrades - always remediate
                remediations.push(Remediation::YumDnf(YumDnfOperation::from(
                    YumDnfInternalOperation::Upgrade,
                    package_manager,
                    r#become.clone(),
                )));
            }
            Self::PackageState {
                package,
                state: desired_state,
            } => {
                let package_is_currently_installed =
                    is_package_installed(transport, package, desired_state).await?;

                match (package_is_currently_installed, desired_state) {
                    (true, PackageState::Present) => {}
                    (true, PackageState::Absent) => {
                        remediations.push(Remediation::YumDnf(YumDnfOperation::from(
                            YumDnfInternalOperation::Remove(package.clone()),
                            package_manager.clone(),
                            r#become.clone(),
                        )));
                    }
                    (false, PackageState::Present) => {
                        remediations.push(Remediation::YumDnf(YumDnfOperation::from(
                            YumDnfInternalOperation::Install(package.clone()),
                            package_manager.clone(),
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
enum RedHatFlavoredPackageManager {
    Yum,
    Dnf,
}

impl RedHatFlavoredPackageManager {
    fn command_name(&self) -> &str {
        match self {
            RedHatFlavoredPackageManager::Dnf => "dnf",
            RedHatFlavoredPackageManager::Yum => "yum",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct YumDnfOperation {
    pub operation: YumDnfInternalOperation,
    package_manager: RedHatFlavoredPackageManager,
    r#become: Become,
}

impl YumDnfOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            YumDnfInternalOperation::Install(package_name) => {
                format!("Install - {}", package_name)
            }
            YumDnfInternalOperation::Remove(package_name) => {
                format!("Remove - {}", package_name)
            }
            YumDnfInternalOperation::Upgrade => String::from("Upgrade"),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for YumDnfOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        _host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        let (cmd, r#become, package_name) = match &self.operation {
            YumDnfInternalOperation::Install(package_name) => (
                format!(
                    "{} install -y {}",
                    self.package_manager.command_name(),
                    package_name
                ),
                &self.r#become,
                Some(package_name.clone()),
            ),
            YumDnfInternalOperation::Remove(package_name) => (
                format!(
                    "{} remove -y {}",
                    self.package_manager.command_name(),
                    package_name
                ),
                &self.r#become,
                Some(package_name.clone()),
            ),
            YumDnfInternalOperation::Upgrade => (
                format!(
                    "{} update -y --refresh",
                    self.package_manager.command_name()
                ),
                &self.r#become,
                None,
            ),
        };

        let cmd_result = transport.run_command(cmd.as_str(), r#become).await?;

        if cmd_result.return_code == 0 {
            if let Some(pkg_name) = &package_name {
                let verification_result = match &self.operation {
                    YumDnfInternalOperation::Install(_) => {
                        is_package_installed(transport, pkg_name, &PackageState::Present).await?
                    }
                    YumDnfInternalOperation::Remove(_) => {
                        !is_package_installed(transport, pkg_name, &PackageState::Absent).await?
                    }
                    YumDnfInternalOperation::Upgrade => {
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

impl YumDnfOperation {
    fn from(
        operation: YumDnfInternalOperation,
        package_manager: RedHatFlavoredPackageManager,
        r#become: Become,
    ) -> YumDnfOperation {
        YumDnfOperation {
            operation,
            package_manager,
            r#become,
        }
    }
}

/// Asks the rpm database: `dnf list installed X` exits 0 with dnf5 when X is
/// only available, and refreshes the repositories first. A package wanted
/// `Present` may be named by something it provides, as for `dnf install`; one
/// wanted `Absent` by its own name only.
fn installed_check_command(package: &str, wanted: &PackageState) -> String {
    if package.contains(['*', '?', '[']) {
        return format!(
            "test -n \"$({})\"",
            quoted_command(&["rpm", "-qa", package])
        );
    }
    let by_name = quoted_command(&["rpm", "-q", package]);
    match wanted {
        PackageState::Present => format!(
            "{by_name} || {}",
            quoted_command(&["rpm", "-q", "--whatprovides", package])
        ),
        PackageState::Absent => by_name,
    }
}

async fn is_package_installed<Handler: Transport>(
    transport: &mut Handler,
    package: &str,
    wanted: &PackageState,
) -> Result<bool, RegentError> {
    let test = query(
        transport,
        &installed_check_command(package, wanted),
        &Become::None,
    )
    .await?;
    Ok(test.return_code == 0)
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn the_rpm_database_tells_what_is_installed() {
        assert_eq!(
            installed_check_command("httpd", &PackageState::Present),
            "'rpm' '-q' 'httpd' || 'rpm' '-q' '--whatprovides' 'httpd'"
        );
        assert_eq!(
            installed_check_command("httpd", &PackageState::Absent),
            "'rpm' '-q' 'httpd'"
        );
        assert_eq!(
            installed_check_command("php*", &PackageState::Absent),
            "test -n \"$('rpm' '-qa' 'php*')\""
        );
    }

    #[test]
    fn parsing_yumdnf_module_block_from_yaml_str() {
        let raw_attributes = "---
- Package: httpd
  State: Present

- Package: httpd
  State: Absent

- SystemUpToDate
    ";

        let attributes: Vec<YumDnfDesiredState> = yaml_serde::from_str(raw_attributes).unwrap();
        assert_eq!(
            attributes[0],
            YumDnfDesiredState::PackageState {
                package: "httpd".to_string(),
                state: PackageState::Present
            }
        );

        assert_eq!(
            attributes[1],
            YumDnfDesiredState::PackageState {
                package: "httpd".to_string(),
                state: PackageState::Absent
            }
        );

        assert_eq!(attributes[2], YumDnfDesiredState::SystemUpToDate);
    }

    #[test]
    fn rejecting_incorrect_yumdnf_module_block_from_yaml_str() {
        let raw_attribute = "---
Package: httpd
    ";
        assert!(yaml_serde::from_str::<YumDnfDesiredState>(raw_attribute).is_err());

        let raw_attribute = "---
Package:
State: Absent
    ";
        assert!(yaml_serde::from_str::<YumDnfDesiredState>(raw_attribute).is_err());

        let raw_attribute = "---
Package: httpd
State: Absent
unknown_key: unknown_value
    ";
        assert!(yaml_serde::from_str::<YumDnfDesiredState>(raw_attribute).is_err());
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__package__yumdnf.rs"]
mod proto_conv;
