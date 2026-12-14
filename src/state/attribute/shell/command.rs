//! Shell commands, run as [actions](crate::state::action)
//!
//! A command has no check, so it is an action (`Action: !Command`), run on a
//! change of earlier attributes or at every Apply. For a command guarded by a
//! check, use the [`Exec`](super::exec) attribute.
//!
//! **Compatible OS:**
//! - All POSIX systems (Linux, macOS, FreeBSD) - uses `run_command`
//! - Windows (when `windows` feature is enabled) - uses `run_windows_command`
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::shell::command::CommandDesiredState;
//! use regent_sdk::{Action, Become, DesiredState};
//!
//! let desired_state = DesiredState::new()
//!     .with_action(Action::command(CommandDesiredState::new("systemctl reload nginx"), Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: reload nginx
//!     Become: !Sudo
//!     Action: !Command
//!       Cmd: systemctl reload nginx
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, InitSystem, LinuxFlavor, LinuxSpecifics, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, Timeout};
use crate::secrets::{SecretProvidersPool, SecretReference};
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Transport;
use crate::state::desired_state::Parameter;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// A shell command, the detail of a `Command` action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandDesiredState {
    /// Command to execute. Can be a clear text string or a secret reference.
    cmd: Parameter<String>,
}

impl Timeout for CommandDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(10)
    }
}

impl CommandDesiredState {
    pub fn new(cmd: &str) -> CommandDesiredState {
        CommandDesiredState {
            cmd: Parameter::Clear(cmd.to_string()),
        }
    }

    pub fn new_from_secret(sec_ref: SecretReference) -> CommandDesiredState {
        CommandDesiredState {
            cmd: Parameter::Secret(sec_ref),
        }
    }

    pub fn cmd(&self) -> &Parameter<String> {
        &self.cmd
    }
}

impl Check for CommandDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Shell commands are cross-platform compatible
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandOperation {
    pub cmd: Parameter<String>,
    r#become: Become,
}

impl CommandOperation {
    pub fn new(cmd: Parameter<String>, r#become: Become) -> Self {
        Self { cmd, r#become }
    }

    pub fn display(&self) -> String {
        format!("Run command : {}", self.cmd)
    }
}

impl Check for CommandOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Shell commands are cross-platform compatible
        Ok(())
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for CommandOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        optional_secret_provider: &Option<SecretProvidersPool>,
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

        let cmd_string = self
            .cmd
            .clone()
            .inner_raw(optional_secret_provider)
            .await
            .unwrap();

        match os_kind {
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => {
                let cmd_result = transport.run_windows_command(&cmd_string).await;

                match cmd_result {
                    Ok(result) => {
                        if result.return_code == 0 {
                            Ok(InternalOperationOutcome::Success(Some(result.stdout)))
                        } else {
                            Ok(InternalOperationOutcome::Failure(format!(
                                "RC : {}, STDOUT : {}, STDERR : {}",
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
            OsKind::Linux(_) | OsKind::FreeBsd(_) | OsKind::MacOs(_) | OsKind::Unknown => {
                // Execute command on POSIX systems using run_command
                let cmd_result = transport.run_command(&cmd_string, &self.r#become).await;

                match cmd_result {
                    Ok(result) => {
                        if result.return_code == 0 {
                            Ok(InternalOperationOutcome::Success(Some(result.stdout)))
                        } else {
                            Ok(InternalOperationOutcome::Failure(format!(
                                "RC : {}, STDOUT : {}, STDERR : {}",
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_service_module_block_from_yaml_str() {
        let raw_attributes = "---
- Cmd: ls -ltrh";

        let _attributes: Vec<CommandDesiredState> = yaml_serde::from_str(raw_attributes).unwrap();
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__shell__command.rs"]
mod proto_conv;
