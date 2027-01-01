//! Template file management attribute
//!
//! This module provides the `TemplateDesiredState` type for rendering a
//! [Tera](https://docs.rs/tera/latest/tera/) template and writing the result to a
//! destination file on the managed host. The template source can be a file path
//! (`TemplateOrigin::File`) or an inline string (`TemplateOrigin::InLine`), and
//! can be combined with an optional context map of variables.
//!
//! **Compatible OS:** Linux
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use std::path::PathBuf;
//! use std::collections::HashMap;
//! use regent_sdk::state::attribute::utilities::template::TemplateDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Render a template file to /etc/nginx/nginx.conf
//! let nginx = TemplateDesiredState::from_file(
//!     PathBuf::from("/etc/regent/templates/nginx.conf.j2"),
//!     PathBuf::from("/etc/nginx/nginx.conf"),
//! );
//!
//! // Render an inline template with a context map
//! let context = HashMap::from([("port".to_string(), "8080".to_string())]);
//!
//! let server_block = TemplateDesiredState::from_inline_with_additional_context(
//!     "server { listen {{ port }}; }".to_string(),
//!     PathBuf::from("/etc/nginx/conf.d/default.conf"),
//!     context,
//! );
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::template(nginx, Become::Sudo, None))
//!     .with_attribute(Attribute::template(server_block, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Render nginx config from template file
//!     Become: !Sudo
//!     Detail: !Template
//!       Template: !File /etc/regent/templates/nginx.conf.template
//!       Destination: /etc/nginx/nginx.conf
//!       Context:
//!         server_name: example.com
//!         port: 8080
//! ```
//!
//! For an inline template:
//!
//! ```yaml
//! Attributes:
//!   - Name: Render server block inline
//!     Become: !Sudo
//!     Detail: !Template
//!       Template: !InLine |
//!         [Server]
//!         host = {{ host }}
//!         port = {{ port }}
//!         timeout = {{ 2 * 50 }}
//!       Destination: /etc/myapp/config.toml
//!       Context:
//!         host: srv.mydomain.com
//!         port: 443
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, OsKind};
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
use std::{collections::HashMap, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TemplateOrigin {
    File(PathBuf),
    InLine(String),
}

/// Manual `Serialize` implementation, required to escape the in-line tera template
/// when rendering tera at Attribute level (normal process, not specific to this Template attribute).
/// If not escaped, the Inline content will get prematurely rendered with wrong tera context
/// when attribute level "consider_context" method is called.
impl Serialize for TemplateOrigin {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            TemplateOrigin::File(path) => {
                serializer.serialize_newtype_variant("TemplateOrigin", 0, "File", path)
            }
            TemplateOrigin::InLine(content) => {
                let wrapped = format!("{{% raw %}}{}{{% endraw %}}", content);
                serializer.serialize_newtype_variant("TemplateOrigin", 1, "InLine", &wrapped)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TemplateDesiredState {
    pub template: TemplateOrigin,
    pub destination: PathBuf,
    pub context: Option<HashMap<String, String>>,
}

impl Timeout for TemplateDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(2)
    }
}

impl RetryDelay for TemplateDesiredState {}

impl TemplateDesiredState {
    pub fn from_file(file: PathBuf, destination: PathBuf) -> TemplateDesiredState {
        TemplateDesiredState {
            template: TemplateOrigin::File(file),
            destination,
            context: None,
        }
    }

    pub fn from_file_with_additional_context(
        file: PathBuf,
        destination: PathBuf,
        context: HashMap<String, String>,
    ) -> TemplateDesiredState {
        TemplateDesiredState {
            template: TemplateOrigin::File(file),
            destination,
            context: Some(context),
        }
    }

    pub fn from_inline(inline: String, destination: PathBuf) -> TemplateDesiredState {
        TemplateDesiredState {
            template: TemplateOrigin::InLine(inline),
            destination,
            context: None,
        }
    }

    pub fn from_inline_with_additional_context(
        inline: String,
        destination: PathBuf,
        context: HashMap<String, String>,
    ) -> TemplateDesiredState {
        TemplateDesiredState {
            template: TemplateOrigin::InLine(inline),
            destination,
            context: Some(context),
        }
    }
}

impl Check for TemplateDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) => Ok(()),
            // written through PowerShell
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but templates are only supported on Linux and Windows (windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

fn exists_command(destination: &str) -> String {
    format!("test -f {destination}")
}

/// In the answer pool, it runs whether the file exists or not: without the test,
/// reading a device would never end.
fn read_command(destination: &str) -> String {
    format!("test -f {destination} && cat {destination}")
}

impl PoolCommands for TemplateDesiredState {
    fn pool_commands(&self, host_facts: &Option<HostFacts>, r#become: &Become) -> Vec<PoolCommand> {
        if let Some(facts) = host_facts
            && !matches!(facts.os_kind(), OsKind::Linux(_))
        {
            return Vec::new();
        }
        let destination = self.destination.to_string_lossy();
        vec![
            PoolCommand::new(exists_command(&destination), r#become),
            PoolCommand::new(read_command(&destination), r#become),
        ]
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for TemplateDesiredState {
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

        let expected_content = render_template_content(&self.template, &self.context)?;

        let destination = self.destination.to_string_lossy();

        #[cfg(feature = "windows")]
        if is_windows(host_facts) {
            let current = crate::hosts::windows::read_file(transport, &destination)
                .await
                .map_err(|e| {
                    RegentError::FailedDryRunEvaluation(format!(
                        "Unable to read destination file {destination}: {e:?}"
                    ))
                })?;
            let action = match current {
                None => Some(DestinationFileAction::CreateFile),
                Some(bytes)
                    if !same_content(&String::from_utf8_lossy(&bytes), &expected_content) =>
                {
                    Some(DestinationFileAction::WrongContent)
                }
                Some(_) => None,
            };
            return match action {
                None => Ok(AttributeComplianceAssessment::Compliant),
                Some(destination_action) => Ok(AttributeComplianceAssessment::NonCompliant(
                    RemediationsList::from(vec![Remediation::Template(TemplateOperation {
                        template: self.template.clone(),
                        destination: self.destination.clone(),
                        destination_action,
                        context: self.context.clone(),
                        r#become: r#become.clone(),
                    })])?,
                )),
            };
        }

        // Check whether the destination file already exists on the host.
        let file_exists = transport
            .run_command(&exists_command(&destination), r#become)
            .await
            .map_err(|details| {
                RegentError::FailedDryRunEvaluation(format!(
                    "Unable to check existence of destination file {}: {:?}",
                    destination, details
                ))
            })?
            .return_code
            == 0;

        if !file_exists {
            return Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(vec![Remediation::Template(TemplateOperation {
                    template: self.template.clone(),
                    destination: self.destination.clone(),
                    destination_action: DestinationFileAction::CreateFile,
                    context: self.context.clone(),
                    r#become: r#become.clone(),
                })])?,
            ));
        }

        let current_content = transport
            .run_command(&read_command(&destination), r#become)
            .await
            .map_err(|details| {
                RegentError::FailedDryRunEvaluation(format!(
                    "Unable to read destination file {}: {:?}",
                    destination, details
                ))
            })?
            .stdout;

        if current_content.trim_end_matches('\n') == expected_content.trim_end_matches('\n') {
            Ok(AttributeComplianceAssessment::Compliant)
        } else {
            // Content differs: remediation is a full content replacement.
            Ok(AttributeComplianceAssessment::NonCompliant(
                RemediationsList::from(vec![Remediation::Template(TemplateOperation {
                    template: self.template.clone(),
                    destination: self.destination.clone(),
                    destination_action: DestinationFileAction::WrongContent,
                    context: self.context.clone(),
                    r#become: r#become.clone(),
                })])?,
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum DestinationFileAction {
    WrongContent,
    CreateFile,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateOperation {
    template: TemplateOrigin,
    destination: PathBuf,
    destination_action: DestinationFileAction,
    context: Option<HashMap<String, String>>,
    r#become: Become,
}

impl Check for TemplateOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        match host_facts.os_kind() {
            OsKind::Linux(_) => Ok(()),
            // written through PowerShell
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but templates are only supported on Linux and Windows (windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

impl TemplateOperation {
    pub fn display(&self) -> String {
        match &self.destination_action {
            DestinationFileAction::WrongContent => "Destination file content is wrong".to_string(),
            DestinationFileAction::CreateFile => "Destination file does not exist".to_string(),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for TemplateOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        let expected_content = render_template_content(&self.template, &self.context)?;

        let destination = self.destination.to_string_lossy();

        #[cfg(feature = "windows")]
        if is_windows(host_facts) {
            if let Err(e) = crate::hosts::windows::write_file(
                transport,
                &destination,
                expected_content.as_bytes(),
            )
            .await
            {
                return Ok(InternalOperationOutcome::Failure(e));
            }
            let written = crate::hosts::windows::read_file(transport, &destination)
                .await
                .map_err(|e| {
                    RegentError::FailedDryRunEvaluation(format!(
                        "Unable to read destination file {destination} for verification: {e:?}"
                    ))
                })?;
            return Ok(match written {
                Some(bytes)
                    if same_content(&String::from_utf8_lossy(&bytes), &expected_content) =>
                {
                    InternalOperationOutcome::Success(None)
                }
                other => InternalOperationOutcome::Failure(format!(
                    "post-verification failed (expected: {expected_content:?}, real: {:?})",
                    other.map(|b| String::from_utf8_lossy(&b).to_string())
                )),
            });
        }

        // Overwrite the destination file if it exists, or create it otherwise.
        // "printf ... > file" handles both cases: it truncates an existing file
        // and creates a new one when the file is absent. DestinationFileAction is
        // only used at assessment step to distinguish reasons for non-compliance.
        // Remediation is the same anyway.
        let cmd = format!(
            "printf '{}' > {}",
            escape_for_printf(&expected_content),
            destination
        );

        let cmd_result = transport
            .run_command(cmd.as_str(), &self.r#become)
            .await
            .map_err(|details| {
                RegentError::FailureToRunCommand(format!(
                    "Unable to write rendered template to {}: {:?}",
                    destination, details
                ))
            })?;

        if cmd_result.return_code != 0 {
            return Ok(InternalOperationOutcome::Failure(format!(
                "RC: {}, STDOUT: {}, STDERR: {}",
                cmd_result.return_code, cmd_result.stdout, cmd_result.stderr
            )));
        }

        let verification = transport
            .run_command(&format!("cat {}", destination), &self.r#become)
            .await
            .map_err(|details| {
                RegentError::FailedDryRunEvaluation(format!(
                    "Unable to read destination file {} for verification: {:?}",
                    destination, details
                ))
            })?
            .stdout;

        if verification.trim_end_matches('\n') == expected_content.trim_end_matches('\n') {
            Ok(InternalOperationOutcome::Success(None))
        } else {
            Ok(InternalOperationOutcome::Failure(format!(
                "Command succeeded but post-verification failed (expected : {:?}, real : {:?}",
                expected_content, verification
            )))
        }
    }
}

fn render_template_content(
    template: &TemplateOrigin,
    context: &Option<HashMap<String, String>>,
) -> Result<String, RegentError> {
    let template_str = match template {
        TemplateOrigin::File(path) => std::fs::read_to_string(path).map_err(|details| {
            RegentError::FailedDryRunEvaluation(format!(
                "Unable to read template file {:?}: {}",
                path, details
            ))
        })?,
        TemplateOrigin::InLine(content) => content.clone(),
    };

    let tera_context = match context {
        Some(variables) => tera::Context::from_serialize(variables).map_err(|details| {
            RegentError::FailureToConsiderContext(format!(
                "Failed to build template context: {}",
                details
            ))
        })?,
        None => tera::Context::new(),
    };

    tera::Tera::one_off(&template_str, &tera_context, true).map_err(|details| {
        RegentError::FailureToConsiderContext(format!("Failed to render template: {}", details))
    })
}

/// Whether the host is Windows (feature `windows`).
#[cfg(feature = "windows")]
fn is_windows(host_facts: &Option<HostFacts>) -> bool {
    host_facts
        .as_ref()
        .is_some_and(|props| matches!(props.os_kind(), OsKind::Windows(_)))
}

/// Same rendered content, ignoring trailing line endings (like the `cat`
/// comparison on Unix hosts).
#[cfg_attr(not(feature = "windows"), allow(dead_code))]
fn same_content(current: &str, expected: &str) -> bool {
    current.trim_end_matches(['\n', '\r']) == expected.trim_end_matches(['\n', '\r'])
}

fn escape_for_printf(content: &str) -> String {
    content
        .replace('\\', "\\\\")
        .replace('%', "%%")
        .replace('\n', "\\n")
        .replace('\'', "'\\''")
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__utilities__template.rs"]
mod proto_conv;
