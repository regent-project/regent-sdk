//! Hostname management attribute
//!
//! This module provides the `HostnameDesiredState` type for setting and managing
//! the system hostname.
//!
//! **Compatible OS:**
//! - Linux, macOS, FreeBSD - uses hostnamectl or /etc/hostname
//! - Windows (when `windows` feature is enabled) - uses Windows hostname commands
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::system::hostname::HostnameDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Set hostname using systemd method
//! let hostname = HostnameDesiredState::via_systemd("myserver.example.com");
//!
//! // Or let the method be picked from the host's properties
//! let auto_hostname = HostnameDesiredState::named("myserver.example.com");
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::hostname(hostname, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Hostname must be myserver.example.com
//!     Become: !Sudo
//!     Detail: !Hostname
//!       Name: myserver.example.com
//!       Method: !Systemd
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, InitSystem, LinuxFlavor, LinuxSpecifics, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::hosts::pool::{PoolCommand, PoolCommands};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const HOSTNAME_COMMAND: &str = "cat /etc/hostname";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum HostnameMethod {
    /// Uses hostnamectl set-hostname (systemd, persistent across reboots)
    Systemd,
    /// Uses hostname command + writes /etc/hostname (non-systemd systems)
    Generic,
    #[cfg(feature = "windows")]
    /// Uses Windows hostname command (Windows only)
    Windows,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct HostnameDesiredState {
    name: String,
    /// Method to use for setting the hostname (defaults to auto-detection)
    method: Option<HostnameMethod>,
}

impl Timeout for HostnameDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
}

impl RetryDelay for HostnameDesiredState {}

impl HostnameDesiredState {
    pub fn new(hostname: &str, method: Option<HostnameMethod>) -> HostnameDesiredState {
        HostnameDesiredState {
            name: hostname.to_string(),
            method,
        }
    }

    /// Set the hostname with the default method of the host's OS
    /// (systemd on Linux, generic on macOS and FreeBSD, Windows on Windows)
    pub fn named(hostname: &str) -> HostnameDesiredState {
        Self::new(hostname, None)
    }

    /// Set the hostname with `hostnamectl set-hostname` (systemd)
    pub fn via_systemd(hostname: &str) -> HostnameDesiredState {
        Self::new(hostname, Some(HostnameMethod::Systemd))
    }

    /// Set the hostname with the `hostname` command and `/etc/hostname` (non-systemd systems)
    pub fn via_generic(hostname: &str) -> HostnameDesiredState {
        Self::new(hostname, Some(HostnameMethod::Generic))
    }

    /// Set the hostname with the Windows hostname command
    #[cfg(feature = "windows")]
    pub fn via_windows(hostname: &str) -> HostnameDesiredState {
        Self::new(hostname, Some(HostnameMethod::Windows))
    }
}

impl Check for HostnameDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        if self.name.is_empty() {
            return Err(RegentError::IncoherentDesiredState(
                "Hostname cannot be empty.".to_string(),
            ));
        } else if let Err(details) = is_valid_hostname(&self.name) {
            return Err(RegentError::IncoherentDesiredState(details));
        }

        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) | OsKind::MacOs(_) | OsKind::FreeBsd(_) => Ok(()),
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but hostname management is only supported on Unix-like systems or Windows (with windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

impl PoolCommands for HostnameDesiredState {
    fn pool_commands(&self, host_facts: &Option<HostFacts>, _become: &Become) -> Vec<PoolCommand> {
        if let Some(facts) = host_facts
            && !matches!(facts.os_kind(), OsKind::Linux(_))
        {
            return Vec::new();
        }
        vec![PoolCommand::new(HOSTNAME_COMMAND, &Become::None)]
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for HostnameDesiredState {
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

        if let Err(details) = self.check() {
            return Err(RegentError::FailedDryRunEvaluation(format!(
                "Runtime check failed : {}",
                details
            )));
        }

        // Determine the effective OS kind - assume Linux if HostFacts is None
        let os_kind = host_facts
            .as_ref()
            .map(|props| props.os_kind())
            .unwrap_or(&OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                init_system: InitSystem::Systemd,
            }));

        let current_hostname = match os_kind {
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => match transport.run_windows_command("hostname").await {
                Ok(result) => {
                    if result.return_code != 0 {
                        return Err(RegentError::FailedDryRunEvaluation(
                            "Failed to get current hostname on Windows".to_string(),
                        ));
                    }
                    result.stdout.trim().to_string()
                }
                Err(e) => {
                    return Err(RegentError::FailedDryRunEvaluation(format!(
                        "Unable to get hostname on Windows: {:?}",
                        e
                    )));
                }
            },
            OsKind::Linux(_) | OsKind::MacOs(_) | OsKind::FreeBsd(_) => {
                match transport.run_command(HOSTNAME_COMMAND, &Become::None).await {
                    Ok(result) => {
                        if result.return_code != 0 {
                            return Err(RegentError::FailedDryRunEvaluation(
                                "Failed to get current hostname".to_string(),
                            ));
                        }
                        result.stdout.trim().to_string()
                    }
                    Err(e) => {
                        return Err(RegentError::FailedDryRunEvaluation(format!(
                            "Unable to get hostname: {:?}",
                            e
                        )));
                    }
                }
            }
            OsKind::Unknown => {
                return Err(RegentError::FailedDryRunEvaluation(
                    "Cannot determine hostname on unknown OS".to_string(),
                ));
            }
        };

        if current_hostname == self.name {
            return Ok(AttributeComplianceAssessment::Compliant);
        }

        let method = match os_kind {
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => {
                // On Windows, only Windows method makes sense
                self.method.clone().unwrap_or(HostnameMethod::Windows)
            }
            OsKind::Linux(_) => {
                // On Linux, use user preference or default to Systemd
                self.method.clone().unwrap_or(HostnameMethod::Systemd)
            }
            OsKind::MacOs(_) | OsKind::FreeBsd(_) => {
                // On macOS and FreeBSD, Generic method is more appropriate
                self.method.clone().unwrap_or(HostnameMethod::Generic)
            }
            OsKind::Unknown => {
                return Err(RegentError::FailedDryRunEvaluation(
                    "Cannot set hostname on unknown OS".to_string(),
                ));
            }
        };

        Ok(AttributeComplianceAssessment::NonCompliant(
            RemediationsList::from(vec![Remediation::Hostname(HostnameOperation::from(
                HostnameInternalOperation::SetHostname {
                    name: self.name.clone(),
                    method,
                },
                r#become.clone(),
            ))])
            .unwrap(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum HostnameInternalOperation {
    SetHostname {
        name: String,
        method: HostnameMethod,
    },
}

impl std::fmt::Display for HostnameInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostnameInternalOperation::SetHostname { name, .. } => {
                write!(f, "set hostname to {}", name)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostnameOperation {
    pub operation: HostnameInternalOperation,
    r#become: Become,
}

impl HostnameOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            HostnameInternalOperation::SetHostname { name, .. } => {
                format!("Set hostname to {}", name)
            }
        }
    }

    fn from(operation: HostnameInternalOperation, r#become: Become) -> HostnameOperation {
        HostnameOperation {
            operation,
            r#become,
        }
    }
}

impl Check for HostnameOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) | OsKind::MacOs(_) | OsKind::FreeBsd(_) => Ok(()),
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but hostname management is only supported on Unix-like systems or Windows (with windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for HostnameOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        // Determine the effective OS kind - assume Linux if HostFacts is None
        let os_kind = host_facts
            .as_ref()
            .map(|props| props.os_kind())
            .unwrap_or(&OsKind::Linux(LinuxSpecifics {
                linux_flavor: LinuxFlavor::Debian,
                init_system: InitSystem::Systemd,
            }));

        match os_kind {
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => {
                let (name, method) = match &self.operation {
                    HostnameInternalOperation::SetHostname { name, method } => (name, method),
                };

                let cmd = match method {
                    HostnameMethod::Windows => format!("hostname {}", name),
                    // For Windows, we'll use the Windows method even if user specified systemd/generic
                    HostnameMethod::Systemd | HostnameMethod::Generic => {
                        format!("hostname {}", name)
                    }
                };

                let cmd_result = transport.run_windows_command(&cmd).await;

                match cmd_result {
                    Ok(result) => {
                        if result.return_code == 0 {
                            Ok(InternalOperationOutcome::Success(None))
                        } else {
                            Ok(InternalOperationOutcome::Failure(format!(
                                "RC: {}, STDOUT: {}, STDERR: {}",
                                result.return_code, result.stdout, result.stderr
                            )))
                        }
                    }
                    Err(e) => Ok(InternalOperationOutcome::Failure(format!(
                        "Command execution failed: {:?}",
                        e
                    ))),
                }
            }
            OsKind::Linux(_) | OsKind::MacOs(_) | OsKind::FreeBsd(_) => {
                let (name, method) = match &self.operation {
                    HostnameInternalOperation::SetHostname { name, method } => (name, method),
                };

                // Build Unix hostname command
                let cmd = match method {
                    HostnameMethod::Systemd => format!("hostnamectl set-hostname {}", name),
                    HostnameMethod::Generic => {
                        format!("hostname {} && echo {} > /etc/hostname", name, name)
                    }
                    #[cfg(feature = "windows")]
                    HostnameMethod::Windows => {
                        // On Unix, use systemd as fallback for Windows method
                        format!("hostnamectl set-hostname {}", name)
                    }
                };

                // Execute Unix command
                let cmd_result = transport.run_command(&cmd, &self.r#become).await;

                match cmd_result {
                    Ok(result) => {
                        if result.return_code == 0 {
                            Ok(InternalOperationOutcome::Success(None))
                        } else {
                            Ok(InternalOperationOutcome::Failure(format!(
                                "RC: {}, STDOUT: {}, STDERR: {}",
                                result.return_code, result.stdout, result.stderr
                            )))
                        }
                    }
                    Err(e) => Ok(InternalOperationOutcome::Failure(format!(
                        "Command execution failed: {:?}",
                        e
                    ))),
                }
            }
            OsKind::Unknown => Err(RegentError::FailedDryRunEvaluation(
                "Cannot set hostname on unknown OS".to_string(),
            )),
        }
    }
}

// Checking RFC952 and RFC1123 compliance
fn is_valid_hostname(hostname: &str) -> Result<(), String> {
    if hostname.is_empty() {
        return Err("hostname is empty".to_string());
    }

    if hostname.len() > 253 {
        return Err("hostname too long (max 253 characters)".to_string());
    }

    if hostname.contains("--") {
        return Err("hostname forbidden to have --".to_string());
    }

    for element in hostname.split('.') {
        if element.is_empty() {
            return Err("one empty element between 2 points".to_string());
        } else if element.len() > 63 {
            return Err("element too long (max 63 characters)".to_string());
        }

        for (i, c) in element.chars().enumerate() {
            match c {
                'a'..='z' | '0'..='9' => (),
                '-' => {
                    if i == 0 {
                        return Err("element forbidden to start with -".to_string());
                    } else if i == element.len() - 1 {
                        return Err("element forbidden to end with -".to_string());
                    }
                }
                forbidden_character => {
                    return Err(format!("forbidden character : {forbidden_character}"));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_hostname_module_block_from_yaml_str() {
        let raw_attributes = "---
- Name: myserver.example.com

- Name: webserver
  Method: !Systemd

- Name: oldbox
  Method: !Generic
        ";

        let _attributes: Vec<HostnameDesiredState> = yaml_serde::from_str(raw_attributes).unwrap();
    }

    #[test]
    fn method_constructors_match_explicit_form() {
        assert_eq!(
            HostnameDesiredState::named("myserver"),
            HostnameDesiredState::new("myserver", None)
        );
        assert_eq!(
            HostnameDesiredState::via_systemd("myserver"),
            HostnameDesiredState::new("myserver", Some(HostnameMethod::Systemd))
        );
        assert_eq!(
            HostnameDesiredState::via_generic("myserver"),
            HostnameDesiredState::new("myserver", Some(HostnameMethod::Generic))
        );
        #[cfg(feature = "windows")]
        assert_eq!(
            HostnameDesiredState::via_windows("myserver"),
            HostnameDesiredState::new("myserver", Some(HostnameMethod::Windows))
        );
    }

    #[test]
    fn is_valid_hostname_rejects_empty_hostname() {
        assert!(is_valid_hostname("").is_err());
    }

    #[test]
    fn is_valid_hostname_rejects_hostname_longer_than_253_chars() {
        let long_hostname = "a".repeat(254);
        assert!(is_valid_hostname(&long_hostname).is_err());
    }

    #[test]
    fn is_valid_hostname_rejects_hostname_with_consecutive_dashes() {
        assert!(is_valid_hostname("my--server").is_err());
    }

    #[test]
    fn is_valid_hostname_rejects_hostname_with_leading_or_trailing_dashes() {
        assert!(is_valid_hostname("-myserver").is_err());
        assert!(is_valid_hostname("myserver-").is_err());
    }

    #[test]
    fn is_valid_hostname_rejects_hostname_with_invalid_chars() {
        assert!(is_valid_hostname("my!server").is_err());
        assert!(is_valid_hostname("my@server").is_err());
    }

    #[test]
    fn is_valid_hostname_accepts_valid_hostname() {
        assert!(is_valid_hostname("myserver").is_ok());
        assert!(is_valid_hostname("myserver.example.com").is_ok());
    }

    #[test]
    fn is_valid_hostname_rejects_hostname_with_labels_longer_than_63_chars() {
        let long_label = format!("element-1.{}.element-2", "a".repeat(64));
        assert!(is_valid_hostname(&format!("{}.example.com", long_label)).is_err());
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__system__hostname.rs"]
mod proto_conv;
