//! Guarded commands (like Puppet's `exec` with `unless` / `creates`)
//!
//! An `Exec` attribute runs `Cmd` only when its guard says the work is not
//! done yet: `Unless` (a command; done when it exits 0) or `Creates` (a
//! path; done when it exists). Assess runs the guard only; Apply runs `Cmd`
//! when needed, and a non-zero exit is a remediation failure. There is no
//! check again after running.
//!
//! **Compatible OS:** POSIX systems; on Windows (feature `windows`) `Unless`
//! only.
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::shell::exec::ExecDesiredState;
//! use regent_sdk::{Attribute, Become, DesiredState};
//!
//! let migrate = ExecDesiredState::unless(
//!     "/opt/app/bin/migrate",
//!     "/opt/app/bin/migrate --status | grep -q up-to-date",
//! );
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::exec(migrate, Become::None, Some("schema migrated".into())))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: schema migrated
//!     Become: !None
//!     Detail: !Exec
//!       Cmd: /opt/app/bin/migrate
//!       Unless: /opt/app/bin/migrate --status | grep -q up-to-date
//!       # or: Creates: /var/lib/app/.migrated
//! ```

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
#[cfg(feature = "windows")]
use crate::hosts::facts::OsKind;
use crate::hosts::managed_host::{AssessCompliance, Timeout};
use crate::hosts::transports::shell_quote;
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::shell::command::CommandOperation;
use crate::state::attribute::{Become, Remediation, RemediationsList, Transport};
use crate::state::compliance::AttributeComplianceAssessment;
use crate::state::desired_state::Parameter;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExecDesiredState {
    /// The command to run when the guard says the work is not done.
    cmd: Parameter<String>,
    /// Done when this command exits 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unless: Option<Parameter<String>>,
    /// Done when this path exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    creates: Option<String>,
}

impl ExecDesiredState {
    pub fn unless(cmd: &str, unless: &str) -> Self {
        Self {
            cmd: Parameter::Clear(cmd.to_string()),
            unless: Some(Parameter::Clear(unless.to_string())),
            creates: None,
        }
    }

    pub fn creates(cmd: &str, path: &str) -> Self {
        Self {
            cmd: Parameter::Clear(cmd.to_string()),
            unless: None,
            creates: Some(path.to_string()),
        }
    }

    pub fn with_cmd(mut self, cmd: Parameter<String>) -> Self {
        self.cmd = cmd;
        self
    }

    pub fn with_unless(mut self, unless: Parameter<String>) -> Self {
        self.unless = Some(unless);
        self
    }
}

impl Timeout for ExecDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(60)
    }
}

impl Check for ExecDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        match (&self.unless, &self.creates) {
            (Some(_), None) => Ok(()),
            (None, Some(path)) if !path.trim().is_empty() => Ok(()),
            (None, Some(_)) => Err(RegentError::AttributeError(
                "Exec: Creates needs a path".to_string(),
            )),
            _ => Err(RegentError::AttributeError(
                "Exec needs exactly one guard: Unless or Creates (a command without guard is an action: `Action: !Command`)"
                    .to_string(),
            )),
        }
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        #[cfg(feature = "windows")]
        if matches!(host_facts.os_kind(), OsKind::Windows(_)) && self.creates.is_some() {
            return Err(RegentError::IncompatibleHost(
                "Exec: Creates is not supported on Windows hosts, use Unless".to_string(),
            ));
        }
        #[cfg(not(feature = "windows"))]
        let _ = host_facts;
        Ok(())
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for ExecDesiredState {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        self.check()?;
        if let Some(facts) = host_facts {
            self.check_host_compatibility(facts)?;
        }
        let guard = match (&self.unless, &self.creates) {
            (Some(unless), _) => unless
                .clone()
                .inner_raw(optional_secret_provider)
                .await
                .map_err(|e| RegentError::FailedToGetSecret(format!("Exec Unless: {e}")))?,
            (None, Some(path)) => format!("test -e {}", shell_quote(path)),
            (None, None) => unreachable!("checked above"),
        };
        #[cfg(feature = "windows")]
        let on_windows = host_facts
            .as_ref()
            .is_some_and(|facts| matches!(facts.os_kind(), OsKind::Windows(_)));
        #[cfg(not(feature = "windows"))]
        let on_windows = false;
        let result = if on_windows {
            #[cfg(feature = "windows")]
            {
                transport.run_windows_command(&guard).await?
            }
            #[cfg(not(feature = "windows"))]
            unreachable!()
        } else {
            transport.run_command(&guard, r#become).await?
        };
        if result.return_code == 0 {
            return Ok(AttributeComplianceAssessment::Compliant);
        }
        Ok(AttributeComplianceAssessment::NonCompliant(
            RemediationsList::from(vec![Remediation::Command(CommandOperation::new(
                self.cmd.clone(),
                r#become.clone(),
            ))])?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_one_guard() {
        let both: ExecDesiredState =
            yaml_serde::from_str("Cmd: x\nUnless: y\nCreates: /z\n").unwrap();
        assert!(both.check().is_err());
        let none: ExecDesiredState = yaml_serde::from_str("Cmd: x\n").unwrap();
        assert!(none.check().is_err());
        assert!(ExecDesiredState::unless("x", "y").check().is_ok());
        assert!(ExecDesiredState::creates("x", "/z").check().is_ok());
        assert!(ExecDesiredState::creates("x", " ").check().is_err());
    }
}
