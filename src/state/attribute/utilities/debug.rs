//! Debug message attribute
//!
//! This module provides the `DebugDesiredState` type for outputting debug messages
//! during compliance assessment. Useful for troubleshooting and logging.
//!
//! **Compatible OS:** All (cross-platform)
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::utilities::debug::DebugDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Output a debug message
//! let debug_msg = DebugDesiredState::builder("Checking system configuration")
//!     .build()
//!     .unwrap();
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::debug(debug_msg, Become::None, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Debug message to print
//!     Become: !None
//!     Detail: !Debug
//!       Msg: "Checking system configuration"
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

/// Configuration for a debug message
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DebugDesiredState {
    /// Debug message to output during compliance assessment
    msg: String,
}

impl Timeout for DebugDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(1)
    }
}

impl RetryDelay for DebugDesiredState {}

impl Check for DebugDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Debug messages are cross-platform compatible
        Ok(())
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for DebugDesiredState {
    async fn assess_compliance(
        &self,
        _transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _privilege: &Become,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        if let Some(props) = host_facts {
            self.check_host_compatibility(props)?;
        }
        // Debug is a no-op that doesn't affect compliance state
        return Ok(AttributeComplianceAssessment::Compliant);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugOperation {}

impl DebugOperation {
    pub fn display(&self) -> String {
        "Debug module".into()
    }
}

impl Timeout for DebugOperation {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(1)
    }
}

impl Check for DebugOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, _host_facts: &HostFacts) -> Result<(), RegentError> {
        // Debug messages are cross-platform compatible
        Ok(())
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for DebugOperation {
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
    fn parsing_debug_module_block_from_yaml_str() {
        let attribute = "---
Msg: some content
    ";

        let attribute: DebugDesiredState = yaml_serde::from_str(attribute).unwrap();

        assert_eq!(attribute.msg, "some content".to_string());
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__utilities__debug.rs"]
mod proto_conv;
