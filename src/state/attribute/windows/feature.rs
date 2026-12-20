//! `WindowsFeature`: a Windows Server role or feature (like DSC's
//! `WindowsFeature`, Ansible's `win_feature`). Feature `windows`.
//!
//! ```yaml
//! Attributes:
//!   - Name: iis
//!     Detail: !WindowsFeature
//!       Name: Web-Server
//!       State: Present              # Present | Absent
//!       IncludeManagementTools: true
//!   - Name: iis scripting
//!     Detail: !WindowsFeature { Name: Web-Scripting-Tools, State: Present }
//! ```
//!
//! Through `Install-WindowsFeature` / `Uninstall-WindowsFeature` on
//! Windows Server; on client editions (no ServerManager module), through
//! `Enable-` / `Disable-WindowsOptionalFeature`, whose names differ (e.g.
//! `IIS-WebServerRole`). A pending restart is reported, never done.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::{
    ApplyDesiredState, AssessCompliance, InternalOperationOutcome, RetryDelay, Timeout,
};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::windows::{
    check_windows, json_of, outcome, powershell, quote, windows_only,
};
use crate::state::attribute::{Become, Remediation, RemediationsList, Transport};
use crate::state::compliance::AttributeComplianceAssessment;

const WHAT: &str = "WindowsFeature";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FeatureState {
    Present,
    Absent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WindowsFeatureDesiredState {
    pub name: String,
    pub state: FeatureState,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_management_tools: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_all_sub_features: bool,
}

impl WindowsFeatureDesiredState {
    pub fn present(name: &str) -> Self {
        Self {
            name: name.to_string(),
            state: FeatureState::Present,
            include_management_tools: false,
            include_all_sub_features: false,
        }
    }

    pub fn absent(name: &str) -> Self {
        Self {
            state: FeatureState::Absent,
            ..Self::present(name)
        }
    }

    pub fn with_management_tools(mut self) -> Self {
        self.include_management_tools = true;
        self
    }

    pub fn with_all_sub_features(mut self) -> Self {
        self.include_all_sub_features = true;
        self
    }

    fn read_script(&self) -> String {
        format!(
            r#"$n = {name}
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {{
  $f = Get-WindowsFeature -Name $n
  if ($null -eq $f) {{ '{{"found":false}}'; exit 0 }}
  @{{ found = $true; installed = [bool]$f.Installed }} | ConvertTo-Json -Compress
}} else {{
  $f = Get-WindowsOptionalFeature -Online -FeatureName $n -ErrorAction SilentlyContinue
  if ($null -eq $f) {{ '{{"found":false}}'; exit 0 }}
  @{{ found = $true; installed = ([string]$f.State -eq 'Enabled') }} | ConvertTo-Json -Compress
}}"#,
            name = quote(&self.name)
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
struct FeatureFacts {
    found: bool,
    installed: bool,
}

impl Timeout for WindowsFeatureDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(30 * 60)
    }
}

impl RetryDelay for WindowsFeatureDesiredState {}

impl Check for WindowsFeatureDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        if self.name.trim().is_empty() {
            return Err(RegentError::IncoherentDesiredState(
                "WindowsFeature: Name is empty".to_string(),
            ));
        }
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        windows_only(host_facts, WHAT)
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for WindowsFeatureDesiredState {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _become: &Become,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        self.check()?;
        if let Some(facts) = host_facts {
            self.check_host_compatibility(facts)?;
        }
        let read = powershell(transport, &self.read_script()).await?;
        let facts: FeatureFacts = json_of(&read, &format!("reading feature {}", self.name))?;
        if !facts.found {
            return Ok(AttributeComplianceAssessment::NonCompliantFatal(format!(
                "Windows feature {} not found",
                self.name
            )));
        }
        let operation = match (self.state, facts.installed) {
            (FeatureState::Present, true) | (FeatureState::Absent, false) => {
                return Ok(AttributeComplianceAssessment::Compliant);
            }
            (FeatureState::Present, false) => WindowsFeatureInternalOperation::Install {
                name: self.name.clone(),
                include_management_tools: self.include_management_tools,
                include_all_sub_features: self.include_all_sub_features,
            },
            (FeatureState::Absent, true) => {
                WindowsFeatureInternalOperation::Uninstall(self.name.clone())
            }
        };
        Ok(AttributeComplianceAssessment::NonCompliant(
            RemediationsList::from(vec![Remediation::WindowsFeature(
                WindowsFeatureOperation::new(operation),
            )])?,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum WindowsFeatureInternalOperation {
    Install {
        name: String,
        include_management_tools: bool,
        include_all_sub_features: bool,
    },
    Uninstall(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowsFeatureOperation {
    pub operation: WindowsFeatureInternalOperation,
}

impl WindowsFeatureOperation {
    pub fn new(operation: WindowsFeatureInternalOperation) -> Self {
        Self { operation }
    }

    pub fn display(&self) -> String {
        match &self.operation {
            WindowsFeatureInternalOperation::Install {
                name,
                include_management_tools: _,
                include_all_sub_features: _,
            } => format!("Install Windows feature {name}"),
            WindowsFeatureInternalOperation::Uninstall(name) => {
                format!("Uninstall Windows feature {name}")
            }
        }
    }

    pub fn script(&self) -> String {
        match &self.operation {
            WindowsFeatureInternalOperation::Install {
                name,
                include_management_tools,
                include_all_sub_features,
            } => format!(
                r#"$n = {name}
if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {{
  $r = Install-WindowsFeature -Name $n{tools}{sub}
  if (-not $r.Success) {{ throw "Install-WindowsFeature $n failed: $($r.ExitCode)" }}
  if ([string]$r.RestartNeeded -eq 'Yes') {{ 'a restart is needed to complete the installation' }}
}} else {{
  $r = Enable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart{all}
  if ($r.RestartNeeded) {{ 'a restart is needed to complete the installation' }}
}}"#,
                name = quote(name),
                tools = if *include_management_tools {
                    " -IncludeManagementTools"
                } else {
                    ""
                },
                sub = if *include_all_sub_features {
                    " -IncludeAllSubFeature"
                } else {
                    ""
                },
                all = if *include_all_sub_features {
                    " -All"
                } else {
                    ""
                },
            ),
            WindowsFeatureInternalOperation::Uninstall(name) => format!(
                r#"$n = {name}
if (Get-Command Uninstall-WindowsFeature -ErrorAction SilentlyContinue) {{
  $r = Uninstall-WindowsFeature -Name $n
  if (-not $r.Success) {{ throw "Uninstall-WindowsFeature $n failed: $($r.ExitCode)" }}
  if ([string]$r.RestartNeeded -eq 'Yes') {{ 'a restart is needed to complete the removal' }}
}} else {{
  $r = Disable-WindowsOptionalFeature -Online -FeatureName $n -NoRestart
  if ($r.RestartNeeded) {{ 'a restart is needed to complete the removal' }}
}}"#,
                name = quote(name)
            ),
        }
    }
}

impl Check for WindowsFeatureOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        windows_only(host_facts, WHAT)
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for WindowsFeatureOperation {
    async fn call(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        _optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        check_windows(host_facts, WHAT)?;
        Ok(outcome(powershell(transport, &self.script()).await))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_form() {
        let feature: WindowsFeatureDesiredState = yaml_serde::from_str(
            "Name: Web-Server\nState: Present\nIncludeManagementTools: true\n",
        )
        .unwrap();
        assert_eq!(
            feature,
            WindowsFeatureDesiredState::present("Web-Server").with_management_tools()
        );
        assert!(feature.check().is_ok());
        assert!(WindowsFeatureDesiredState::absent(" ").check().is_err());
    }

    #[test]
    fn scripts() {
        let install = WindowsFeatureOperation::new(WindowsFeatureInternalOperation::Install {
            name: "Web-Server".into(),
            include_management_tools: true,
            include_all_sub_features: false,
        })
        .script();
        assert!(install.contains("Install-WindowsFeature -Name $n -IncludeManagementTools\n"));
        assert!(install.contains("-NoRestart\n"));
        let uninstall = WindowsFeatureOperation::new(WindowsFeatureInternalOperation::Uninstall(
            "Web-Server".into(),
        ))
        .script();
        assert!(uninstall.contains("Uninstall-WindowsFeature -Name $n"));
        let facts: FeatureFacts =
            serde_json::from_str(r#"{"installed":true,"found":true}"#).unwrap();
        assert!(facts.found && facts.installed);
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__windows__feature.rs"]
mod proto_conv;
