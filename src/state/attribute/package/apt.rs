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
impl RetryDelay for AptDesiredState {
    fn default_delay(&self) -> Duration {
        Duration::from_secs(10)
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

/// The assessment of `SystemUpToDate` refreshes the package lists: it changes
/// the host and may last, it is not for the pool.
impl PoolCommands for AptDesiredState {
    fn pool_commands(&self, host_facts: &Option<HostFacts>, _become: &Become) -> Vec<PoolCommand> {
        if let Some(facts) = host_facts
            && self.check_host_compatibility(facts).is_err()
        {
            return Vec::new();
        }
        let mut commands = vec![
            PoolCommand::available("apt-get", &Become::None),
            PoolCommand::available("dpkg", &Become::None),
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
                    .run_command("apt-get update -y && apt-get -s -u upgrade", r#become)
                    .await
                {
                    Ok(r) if r.return_code == 0 => {
                        let packages = pending_upgrades(&r.stdout);
                        if !packages.is_empty() {
                            let mut operation =
                                AptOperation::from(AptInternalOperation::Upgrade, r#become.clone());
                            operation.packages = packages;
                            remediations.push(Remediation::Apt(operation));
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
                let package_is_currently_installed =
                    is_package_installed(transport, package, desired_state).await?;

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
    /// `Upgrade`: the packages the assessment found upgradable (empty in
    /// reports of regent-sdk 0.31.1 and older)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    packages: Vec<String>,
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
            AptInternalOperation::Upgrade => upgrade_display(&self.packages),
        }
    }

    /// `Upgrade`: the packages the assessment found upgradable
    pub fn packages(&self) -> &[String] {
        &self.packages
    }
}

const DISPLAYED_PACKAGES: usize = 20;

fn upgrade_display(packages: &[String]) -> String {
    match packages.len() {
        0 => String::from("Upgrade"),
        count if count <= DISPLAYED_PACKAGES => {
            format!("Upgrade {count} package(s): {}", packages.join(", "))
        }
        count => format!(
            "Upgrade {count} package(s): {} and {} more",
            packages[..DISPLAYED_PACKAGES].join(", "),
            count - DISPLAYED_PACKAGES
        ),
    }
}

/// Packages of `apt-get -s upgrade`'s output: one `Inst <package> [<current>] (<new> …)`
/// line per package it would upgrade
fn pending_upgrades(simulation: &str) -> Vec<String> {
    simulation
        .lines()
        .filter_map(|line| line.strip_prefix("Inst "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_string)
        .collect()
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

        let cmd_result = transport.run_command(cmd.as_str(), r#become).await?;

        if cmd_result.return_code == 0 {
            if let Some(pkg_name) = &package_name {
                let verification_result = match &self.operation {
                    AptInternalOperation::Install(_) => {
                        is_package_installed(transport, pkg_name, &PackageState::Present).await?
                    }
                    AptInternalOperation::Remove(_) => {
                        !is_package_installed(transport, pkg_name, &PackageState::Absent).await?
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
            packages: Vec::new(),
        }
    }
}

/// `dpkg -s` also exits 0 for a package removed without its configuration
/// (`rc`) or half installed: enough for `Absent`, which purges it, not for
/// `Present`.
fn installed_check_command(package: &str, wanted: &PackageState) -> String {
    match wanted {
        PackageState::Present => format!(
            "{} | grep -q '^.i '",
            quoted_command(&["dpkg-query", "-W", "-f=${db:Status-Abbrev}\\n", package])
        ),
        PackageState::Absent => quoted_command(&["dpkg", "-s", package]),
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
    fn a_removed_package_with_its_configuration_is_not_installed() {
        assert_eq!(
            installed_check_command("nginx", &PackageState::Present),
            "'dpkg-query' '-W' '-f=${db:Status-Abbrev}\\n' 'nginx' | grep -q '^.i '"
        );
        assert_eq!(
            installed_check_command("nginx", &PackageState::Absent),
            "'dpkg' '-s' 'nginx'"
        );
    }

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
    fn the_simulation_gives_the_upgradable_packages() {
        let simulation = "NOTE: This is only a simulation!
Reading package lists...
Calculating upgrade...
The following packages will be upgraded:
  libssl3t64 openssl
2 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [amd64])
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [amd64])
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [amd64])
Conf openssl (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates [amd64])
";
        assert_eq!(pending_upgrades(simulation), ["libssl3t64", "openssl"]);
        assert!(pending_upgrades("0 upgraded, 0 newly installed, 0 to remove\n").is_empty());
    }

    #[test]
    fn a_long_upgrade_list_is_cut_in_its_display() {
        let packages: Vec<String> = (1..=25).map(|n| format!("p{n}")).collect();
        let shown = upgrade_display(&packages);
        assert!(shown.starts_with("Upgrade 25 package(s): p1, p2,"));
        assert!(shown.ends_with("p20 and 5 more"));
        assert_eq!(
            upgrade_display(&packages[..2]),
            "Upgrade 2 package(s): p1, p2"
        );
        assert_eq!(upgrade_display(&[]), "Upgrade");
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
