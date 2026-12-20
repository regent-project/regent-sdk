//! Host connectivity check (ping) attribute
//!
//! This module provides the `PingDesiredState` type for checking basic connectivity
//! to a managed host. This is essentially a no-op attribute that verifies the host is reachable.
//!
//! **Compatible OS:** All (cross-platform)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::utilities::ping::PingDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Check host connectivity
//! let ping = PingDesiredState::builder()
//!     .build()
//!     .unwrap();
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::ping(ping, Become::None, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Host must be reachable
//!     Become: !None
//!     Detail: !Ping
//! ```

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Transport;
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Configuration for a host connectivity check
///
/// This attribute checks if the host is reachable by running a simple `id` command.
/// It does not require any additional parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PingDesiredState {}

impl Check for PingDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Ping is cross-platform compatible
        Ok(())
    }
}

impl Timeout for PingDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
}

impl RetryDelay for PingDesiredState {}

impl<Handler: Transport> AssessCompliance<Handler> for PingDesiredState {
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
        // Ping is a connectivity check that should not affect compliance state
        // The actual connectivity validation should be handled at the connection level
        let cmd = String::from("id");
        let _cmd_result = transport.run_command(cmd.as_str(), &r#become).await?;

        // Always return Compliant - ping is a pre-requisite check, not a compliance attribute
        return Ok(AttributeComplianceAssessment::Compliant);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PingOperation {
    r#become: Become,
}

impl PingOperation {
    pub fn display(&self) -> String {
        return format!("Check SSH connectivity with remote host");
    }
}

impl Check for PingOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Ping is cross-platform compatible
        Ok(())
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for PingOperation {
    async fn call(
        &self,
        _transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }

        Ok(InternalOperationOutcome::Success(None))
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn parsing_ping_module_block_from_yaml_str() {
        // This is weird to deserialize an empty content. Options may come later for the ping module (timeout for example)
        let raw_attributes = "---
    ";

        let _attribute: PingDesiredState = yaml_serde::from_str(raw_attributes).unwrap();
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__utilities__ping.rs"]
mod proto_conv;
