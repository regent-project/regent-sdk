//! Service management attribute
//!
//! This module provides the `ServiceDesiredState` type for managing system services.
//!
//! **Compatible OS:**
//! - Linux (all distributions with systemd) - uses `systemctl`
//! - Windows (when `windows` feature is enabled) - uses `sc.exe` and `net` commands
//!
//! # Examples
//!
//! ## Rust API
//!
//! ```no_run
//! use regent_sdk::state::attribute::system::service::ServiceDesiredState;
//! use regent_sdk::{Attribute, DesiredState, Become};
//!
//! // Ensure httpd service is running and enabled
//! let httpd = ServiceDesiredState::started_and_enabled("httpd");
//!
//! // Ensure nginx is running but not started at boot
//! let nginx = ServiceDesiredState::started_and_disabled("nginx");
//!
//! // Ensure cups is stopped and not started at boot
//! let cups = ServiceDesiredState::stopped_and_disabled("cups");
//!
//! // Just manage whether service is enabled at boot
//! let mysql = ServiceDesiredState::enabled("mysql", true);
//! let postfix = ServiceDesiredState::disabled("postfix");
//!
//! // Reload nginx when its configuration (an earlier attribute) changed in this Apply
//! let nginx = ServiceDesiredState::started_and_enabled("nginx").reload_on(&["nginx config"]);
//!
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::service(httpd, Become::Sudo, None))
//!     .build();
//! ```
//!
//! ## YAML API
//!
//! ```yaml
//! Attributes:
//!   - Name: Httpd must be running and enabled
//!     Become: !Sudo
//!     Detail: !Service
//!       Name: httpd
//!       State: Started
//!       Enabled: true
//! ```
//!
//! For state-only configuration:
//!
//! ```yaml
//! Attributes:
//!   - Name: Nginx must be stopped
//!     Become: !Sudo
//!     Detail: !Service
//!       Name: nginx
//!       State: Stopped
//! ```
//!
//! Reload or restart after a change of earlier attributes (by `Name`), like
//! Puppet's `subscribe`: in an Apply, the service is reloaded (restarted)
//! when one of them was remediated in this run, then re-checked. An Assess
//! never finds it non-compliant for that reason.
//!
//! ```yaml
//! Attributes:
//!   - Name: nginx config
//!     Become: !Sudo
//!     Detail: !Template
//!       Template: !File templates/nginx.conf
//!       Destination: /etc/nginx/nginx.conf
//!   - Name: nginx
//!     Become: !Sudo
//!     Detail: !Service
//!       Name: nginx
//!       State: Started
//!       Enabled: true
//!       ReloadOn: [nginx config]
//! ```
//!
//! Restart the service when it is running but does not answer (see
//! [`Liveness`]); the re-check probes it again, `Retries` / `Delay` give it
//! time to start:
//!
//! ```yaml
//! Attributes:
//!   - Name: myapp
//!     Become: !Sudo
//!     Detail: !Service
//!       Name: myapp
//!       State: Started
//!       Enabled: true
//!       Liveness:
//!         AnyOf:
//!           - !Http { Url: 'http://localhost:8080/api/ping?db=sales', Status: [200] }
//!           - !Http { Url: 'http://localhost:8080/api/ping?db=stock', Status: [200] }
//!         Timeout: 10s
//!     Retries: 3
//!     Delay: 5s
//! ```
//!
//! For enabled-only configuration:
//!
//! ```yaml
//! Attributes:
//!   - Name: MySQL must be disabled at boot
//!     Become: !Sudo
//!     Detail: !Service
//!       Name: mysql
//!       Enabled: false
//! ```

use crate::error::RegentError;
use crate::hosts::facts::{HostFacts, InitSystem, LinuxFlavor, LinuxSpecifics, OsKind};
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::Become;
use crate::state::attribute::Remediation;
use crate::state::attribute::RemediationsList;
use crate::state::attribute::Transport;
use crate::state::attribute::probe::PROBE_MARGIN;
use crate::state::attribute::probe::liveness::{Liveness, OnFailure};
use crate::state::compliance::AttributeComplianceAssessment;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tracing::{info, warn};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ServiceState {
    Started,
    Stopped,
}

/// Configuration for a system service: its running state and/or boot
/// enablement, and what it reloads or restarts after.
///
/// # YAML Representation
///
/// ## State with enabled:
/// ```yaml
/// Name: httpd
/// State: Started
/// Enabled: true
/// ```
///
/// ## Enabled only:
/// ```yaml
/// Name: mysql
/// Enabled: true
/// ```
///
/// ## Reload after a change:
/// ```yaml
/// Name: nginx
/// State: Started
/// Enabled: true
/// ReloadOn: [nginx config]
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all_fields = "PascalCase")]
#[serde(untagged, from = "ServiceFields")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ServiceDesiredState {
    /// Manage the service's running state and/or boot enablement
    State {
        /// Name of the service
        name: String,
        /// Desired running state of the service (optional - can be omitted for enabled-only config)
        #[serde(default)]
        state: Option<ServiceState>,
        /// Whether the service should be enabled at boot
        enabled: bool,
        /// Restart when one of these earlier attributes (by `Name`) was
        /// remediated in this Apply.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        restart_on: Vec<String>,
        /// Reload when one of these earlier attributes (by `Name`) was
        /// remediated in this Apply (a restart wins when both apply).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        reload_on: Vec<String>,
        /// Probes the started service must answer, and what to do otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        liveness: Option<Liveness>,
    },
}

/// Read without serde's untagged buffering, which refuses the YAML tags of
/// `Liveness` probes (`!Http`, …).
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ServiceFields {
    /// Name of the service
    name: String,
    /// Desired running state of the service (optional - can be omitted for enabled-only config)
    #[serde(default)]
    state: Option<ServiceState>,
    /// Whether the service should be enabled at boot
    enabled: bool,
    /// Restart when one of these earlier attributes (by `Name`) was
    /// remediated in this Apply.
    #[serde(default)]
    restart_on: Vec<String>,
    /// Reload when one of these earlier attributes (by `Name`) was
    /// remediated in this Apply (a restart wins when both apply).
    #[serde(default)]
    reload_on: Vec<String>,
    /// Probes the started service must answer, and what to do otherwise.
    #[serde(default)]
    liveness: Option<Liveness>,
}

impl From<ServiceFields> for ServiceDesiredState {
    fn from(fields: ServiceFields) -> Self {
        let ServiceFields {
            name,
            state,
            enabled,
            restart_on,
            reload_on,
            liveness,
        } = fields;
        ServiceDesiredState::State {
            name,
            state,
            enabled,
            restart_on,
            reload_on,
            liveness,
        }
    }
}

impl Timeout for ServiceDesiredState {
    fn default_timeout(&self) -> Duration {
        let ServiceDesiredState::State {
            name: _,
            state: _,
            enabled: _,
            restart_on: _,
            reload_on: _,
            liveness,
        } = self;
        Duration::from_secs(10)
            + liveness
                .as_ref()
                .map(|l| l.longest_wait() + PROBE_MARGIN)
                .unwrap_or_default()
    }
}

impl RetryDelay for ServiceDesiredState {}

impl ServiceDesiredState {
    /// Create a state configuration with running state and boot enablement
    pub fn state(name: &str, state: ServiceState, enabled: bool) -> ServiceDesiredState {
        ServiceDesiredState::State {
            name: name.to_string(),
            state: Some(state),
            enabled,
            restart_on: Vec::new(),
            reload_on: Vec::new(),
            liveness: None,
        }
    }

    /// Create a state configuration: running and enabled at boot
    pub fn started_and_enabled(name: &str) -> ServiceDesiredState {
        Self::state(name, ServiceState::Started, true)
    }

    /// Create a state configuration: running but disabled at boot
    pub fn started_and_disabled(name: &str) -> ServiceDesiredState {
        Self::state(name, ServiceState::Started, false)
    }

    /// Create a state configuration: stopped but enabled at boot
    pub fn stopped_and_enabled(name: &str) -> ServiceDesiredState {
        Self::state(name, ServiceState::Stopped, true)
    }

    /// Create a state configuration: stopped and disabled at boot
    pub fn stopped_and_disabled(name: &str) -> ServiceDesiredState {
        Self::state(name, ServiceState::Stopped, false)
    }

    /// Create an enabled-only configuration (no state management, only enablement)
    pub fn enabled(name: &str, enabled: bool) -> ServiceDesiredState {
        ServiceDesiredState::State {
            name: name.to_string(),
            state: None,
            enabled,
            restart_on: Vec::new(),
            reload_on: Vec::new(),
            liveness: None,
        }
    }

    /// Create a disabled-only configuration (no state management, only enablement)
    pub fn disabled(name: &str) -> ServiceDesiredState {
        Self::enabled(name, false)
    }

    /// Restart after a change of one of these earlier attributes.
    pub fn restart_on(mut self, attributes: &[&str]) -> Self {
        let ServiceDesiredState::State {
            name: _,
            state: _,
            enabled: _,
            restart_on,
            reload_on: _,
            liveness: _,
        } = &mut self;
        *restart_on = attributes.iter().map(|a| a.to_string()).collect();
        self
    }

    /// Reload after a change of one of these earlier attributes.
    pub fn reload_on(mut self, attributes: &[&str]) -> Self {
        let ServiceDesiredState::State {
            name: _,
            state: _,
            enabled: _,
            restart_on: _,
            reload_on,
            liveness: _,
        } = &mut self;
        *reload_on = attributes.iter().map(|a| a.to_string()).collect();
        self
    }

    /// Probe the started service; restart it when the probes fail.
    pub fn with_liveness(mut self, probes: Liveness) -> Self {
        let ServiceDesiredState::State {
            name: _,
            state: _,
            enabled: _,
            restart_on: _,
            reload_on: _,
            liveness,
        } = &mut self;
        *liveness = Some(probes);
        self
    }

    pub fn liveness(&self) -> Option<&Liveness> {
        let ServiceDesiredState::State {
            name: _,
            state: _,
            enabled: _,
            restart_on: _,
            reload_on: _,
            liveness,
        } = self;
        liveness.as_ref()
    }

    /// The earlier attributes it restarts or reloads after.
    pub fn subscriptions(&self) -> impl Iterator<Item = &String> {
        let ServiceDesiredState::State {
            name: _,
            state: _,
            enabled: _,
            restart_on,
            reload_on,
            liveness: _,
        } = self;
        restart_on.iter().chain(reload_on)
    }

    /// The restart (or else reload) due after `changed` attributes were
    /// remediated in this Apply, with the names behind it.
    pub fn triggered(&self, changed: &[String]) -> Option<(ServiceInternalOperation, Vec<String>)> {
        let ServiceDesiredState::State {
            name,
            state: _,
            enabled: _,
            restart_on,
            reload_on,
            liveness: _,
        } = self;
        let by = |names: &Vec<String>| -> Vec<String> {
            names
                .iter()
                .filter(|n| changed.contains(n))
                .cloned()
                .collect()
        };
        let restart = by(restart_on);
        if !restart.is_empty() {
            return Some((ServiceInternalOperation::Restart(name.clone()), restart));
        }
        let reload = by(reload_on);
        if !reload.is_empty() {
            return Some((ServiceInternalOperation::Reload(name.clone()), reload));
        }
        None
    }
}

impl Check for ServiceDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        let ServiceDesiredState::State {
            name,
            state,
            enabled: _,
            restart_on,
            reload_on,
            liveness,
        } = self;
        if (!restart_on.is_empty() || !reload_on.is_empty())
            && *state != Some(ServiceState::Started)
        {
            return Err(RegentError::IncoherentDesiredState(format!(
                "service {name}: RestartOn / ReloadOn need State: Started"
            )));
        }
        if let Some(liveness) = liveness {
            if *state != Some(ServiceState::Started) {
                return Err(RegentError::IncoherentDesiredState(format!(
                    "service {name}: Liveness needs State: Started"
                )));
            }
            if *liveness.on_failure() == OnFailure::Recycle {
                return Err(RegentError::IncoherentDesiredState(format!(
                    "service {name}: a service's Liveness cannot Recycle it (Restart or !Runbook)"
                )));
            }
            liveness.check()?;
        }
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        use crate::hosts::facts::InitSystem;
        let ServiceDesiredState::State {
            name: _,
            state: _,
            enabled: _,
            restart_on: _,
            reload_on: _,
            liveness,
        } = self;
        if let Some(liveness) = liveness {
            liveness.check_host_compatibility(host_facts)?;
        }
        match host_facts.os_kind() {
            OsKind::Linux(linux_specifics) => match linux_specifics.init_system {
                InitSystem::Systemd => Ok(()),
                InitSystem::Unknown => Err(RegentError::IncompatibleHost(
                    "systemctl requires systemd but init system could not be detected".to_string(),
                )),
            },
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but service management is only supported on Linux with systemd or Windows (with windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for ServiceDesiredState {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        self.check()?;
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
                let command_available = transport.is_this_command_available("sc", r#become).await?;

                if !command_available {
                    return Err(RegentError::FailedDryRunEvaluation(
                        "Service management commands (sc) are not available on this Windows host"
                            .to_string(),
                    ));
                }
            }
            OsKind::Linux(_) => {
                let command_available = transport
                    .is_this_command_available("systemctl", r#become)
                    .await?;

                if !command_available {
                    return Err(RegentError::FailedDryRunEvaluation(
                        "Service management commands (systemctl) are not available on this Linux host".to_string(),
                    ));
                }
            }
            OsKind::FreeBsd(_) | OsKind::MacOs(_) | OsKind::Unknown => {}
        }

        let mut remediations: Vec<Remediation> = Vec::new();

        match &self {
            Self::State {
                name,
                state,
                enabled,
                restart_on: _,
                reload_on: _,
                liveness: _,
            } => {
                // TODO : factorize this
                match os_kind {
                    #[cfg(feature = "windows")]
                    OsKind::Windows(_) => {
                        if let Some(desired_state) = state {
                            match windows_service_is_active(transport, name).await {
                                Ok(current_service_activity) => {
                                    match (current_service_activity, desired_state) {
                                        (ServiceActivityStatus::Active, ServiceState::Started)
                                        | (
                                            ServiceActivityStatus::Inactive,
                                            ServiceState::Stopped,
                                        ) => {}
                                        (ServiceActivityStatus::Active, ServiceState::Stopped) => {
                                            remediations.push(Remediation::Service(
                                                ServiceOperation::from(
                                                    ServiceInternalOperation::Stop(name.clone()),
                                                    r#become.clone(),
                                                ),
                                            ));
                                        }
                                        (
                                            ServiceActivityStatus::Inactive,
                                            ServiceState::Started,
                                        ) => {
                                            remediations.push(Remediation::Service(
                                                ServiceOperation::from(
                                                    ServiceInternalOperation::Start(name.clone()),
                                                    r#become.clone(),
                                                ),
                                            ));
                                        }
                                        (
                                            ServiceActivityStatus::ServiceNotFound,
                                            _desired_state,
                                        ) => {
                                            return Ok(
                                                AttributeComplianceAssessment::NonCompliantFatal(
                                                    "service not found".to_string(),
                                                ),
                                            );
                                        }
                                        (
                                            ServiceActivityStatus::UnsupportedCase(details),
                                            _desired_state,
                                        ) => {
                                            return Ok(
                                                AttributeComplianceAssessment::NonCompliantFatal(
                                                    details.to_string(),
                                                ),
                                            );
                                        }
                                    }
                                }
                                Err(error_details) => {
                                    return Err(RegentError::FailedTaskDryRun(format!(
                                        "Unable to check service activity : {error_details}"
                                    )));
                                }
                            }
                        }

                        match windows_service_is_enabled(transport, name).await {
                            Ok(current_service_enabling) => {
                                match (current_service_enabling, *enabled) {
                                    (ServiceEnablingStatus::Enabled, true)
                                    | (ServiceEnablingStatus::Disabled, false) => {}
                                    (ServiceEnablingStatus::Enabled, false) => {
                                        remediations.push(Remediation::Service(
                                            ServiceOperation::from(
                                                ServiceInternalOperation::Disable(name.clone()),
                                                r#become.clone(),
                                            ),
                                        ));
                                        remediations.push(Remediation::Service(
                                            ServiceOperation::from(
                                                ServiceInternalOperation::Enable(name.clone()),
                                                r#become.clone(),
                                            ),
                                        ));
                                    }
                                    (ServiceEnablingStatus::Disabled, true) => {
                                        remediations.push(Remediation::Service(
                                            ServiceOperation::from(
                                                ServiceInternalOperation::Enable(name.clone()),
                                                r#become.clone(),
                                            ),
                                        ));
                                    }
                                    (ServiceEnablingStatus::ServiceNotFound, _desired_state) => {
                                        return Ok(
                                            AttributeComplianceAssessment::NonCompliantFatal(
                                                "service not found".to_string(),
                                            ),
                                        );
                                    }
                                    (
                                        ServiceEnablingStatus::UnsupportedCase(details),
                                        _desired_state,
                                    ) => {
                                        return Ok(
                                            AttributeComplianceAssessment::NonCompliantFatal(
                                                details.to_string(),
                                            ),
                                        );
                                    }
                                }
                            }
                            Err(error_details) => {
                                return Err(RegentError::FailedTaskDryRun(format!(
                                    "Unable to check service activity : {error_details}"
                                )));
                            }
                        }
                    }
                    OsKind::Linux(_) => {
                        if let Some(desired_state) = state {
                            match service_is_active(transport, name).await {
                                Ok(current_service_activity) => {
                                    match (current_service_activity, desired_state) {
                                        (ServiceActivityStatus::Active, ServiceState::Started)
                                        | (
                                            ServiceActivityStatus::Inactive,
                                            ServiceState::Stopped,
                                        ) => {}
                                        (ServiceActivityStatus::Active, ServiceState::Stopped) => {
                                            remediations.push(Remediation::Service(
                                                ServiceOperation::from(
                                                    ServiceInternalOperation::Stop(name.clone()),
                                                    r#become.clone(),
                                                ),
                                            ));
                                        }
                                        (
                                            ServiceActivityStatus::Inactive,
                                            ServiceState::Started,
                                        ) => {
                                            remediations.push(Remediation::Service(
                                                ServiceOperation::from(
                                                    ServiceInternalOperation::Start(name.clone()),
                                                    r#become.clone(),
                                                ),
                                            ));
                                        }
                                        (
                                            ServiceActivityStatus::ServiceNotFound,
                                            _desired_state,
                                        ) => {
                                            return Ok(
                                                AttributeComplianceAssessment::NonCompliantFatal(
                                                    "service not found".to_string(),
                                                ),
                                            );
                                        }
                                        (
                                            ServiceActivityStatus::UnsupportedCase(details),
                                            _desired_state,
                                        ) => {
                                            return Ok(
                                                AttributeComplianceAssessment::NonCompliantFatal(
                                                    details.to_string(),
                                                ),
                                            );
                                        }
                                    }
                                }
                                Err(error_details) => {
                                    return Err(RegentError::FailedTaskDryRun(format!(
                                        "Unable to check service activity : {error_details}"
                                    )));
                                }
                            }
                        }

                        match service_is_enabled(transport, name).await {
                            Ok(current_service_enabling) => {
                                match (current_service_enabling, *enabled) {
                                    (ServiceEnablingStatus::Enabled, true)
                                    | (ServiceEnablingStatus::Disabled, false) => {}
                                    (ServiceEnablingStatus::Enabled, false) => {
                                        remediations.push(Remediation::Service(
                                            ServiceOperation::from(
                                                ServiceInternalOperation::Disable(name.clone()),
                                                r#become.clone(),
                                            ),
                                        ));
                                        remediations.push(Remediation::Service(
                                            ServiceOperation::from(
                                                ServiceInternalOperation::Enable(name.clone()),
                                                r#become.clone(),
                                            ),
                                        ));
                                    }
                                    (ServiceEnablingStatus::Disabled, true) => {
                                        remediations.push(Remediation::Service(
                                            ServiceOperation::from(
                                                ServiceInternalOperation::Enable(name.clone()),
                                                r#become.clone(),
                                            ),
                                        ));
                                    }
                                    (ServiceEnablingStatus::ServiceNotFound, _desired_state) => {
                                        return Ok(
                                            AttributeComplianceAssessment::NonCompliantFatal(
                                                "service not found".to_string(),
                                            ),
                                        );
                                    }
                                    (
                                        ServiceEnablingStatus::UnsupportedCase(details),
                                        _desired_state,
                                    ) => {
                                        return Ok(
                                            AttributeComplianceAssessment::NonCompliantFatal(
                                                details.to_string(),
                                            ),
                                        );
                                    }
                                }
                            }
                            Err(error_details) => {
                                return Err(RegentError::FailedTaskDryRun(format!(
                                    "Unable to check service activity : {error_details}"
                                )));
                            }
                        }
                    }
                    OsKind::FreeBsd(_) | OsKind::MacOs(_) | OsKind::Unknown => {
                        return Err(RegentError::FailedDryRunEvaluation(format!(
                            "Service management is not supported on {:?}",
                            os_kind
                        )));
                    }
                }
            }
        }

        let ServiceDesiredState::State {
            name,
            state: _,
            enabled: _,
            restart_on: _,
            reload_on: _,
            liveness,
        } = self;
        if let (true, Some(liveness)) = (remediations.is_empty(), liveness) {
            let outcome = liveness
                .probe(transport, host_facts, r#become, optional_secret_provider)
                .await?;
            if outcome.holds() {
                info!(target: "run", probes = outcome.summary(), "Liveness holds");
            } else {
                warn!(target: "run", probes = outcome.summary(), "Liveness failed");
                remediations.push(match liveness.on_failure().runbook(outcome.summary()) {
                    Some(runbook) => runbook,
                    None => Remediation::Service(ServiceOperation::from(
                        ServiceInternalOperation::Restart(name.clone()),
                        r#become.clone(),
                    )),
                });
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
#[serde(rename_all = "PascalCase")]
pub enum ServiceInternalOperation {
    Start(String),
    Stop(String),
    Restart(String),
    Reload(String),
    Enable(String),
    Disable(String),
}

impl std::fmt::Display for ServiceInternalOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceInternalOperation::Start(s) => write!(f, "start {}", s),
            ServiceInternalOperation::Stop(s) => write!(f, "stop {}", s),
            ServiceInternalOperation::Restart(s) => write!(f, "restart {}", s),
            ServiceInternalOperation::Reload(s) => write!(f, "reload {}", s),
            ServiceInternalOperation::Enable(s) => write!(f, "enable {}", s),
            ServiceInternalOperation::Disable(s) => write!(f, "disable {}", s),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceOperation {
    pub operation: ServiceInternalOperation,
    r#become: Become,
}

impl ServiceOperation {
    pub fn display(&self) -> String {
        match &self.operation {
            ServiceInternalOperation::Start(s) => format!("Start service {}", s),
            ServiceInternalOperation::Stop(s) => format!("Stop service {}", s),
            ServiceInternalOperation::Restart(s) => format!("Restart service {}", s),
            ServiceInternalOperation::Reload(s) => format!("Reload service {}", s),
            ServiceInternalOperation::Enable(s) => format!("Enable service {}", s),
            ServiceInternalOperation::Disable(s) => format!("Disable service {}", s),
        }
    }

    fn from(operation: ServiceInternalOperation, r#become: Become) -> ServiceOperation {
        ServiceOperation {
            operation,
            r#become,
        }
    }

    pub fn new(operation: ServiceInternalOperation, r#become: Become) -> ServiceOperation {
        Self::from(operation, r#become)
    }
}

impl Check for ServiceOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        use crate::hosts::facts::InitSystem;
        match host_facts.os_kind() {
            OsKind::Linux(linux_specifics) => match linux_specifics.init_system {
                InitSystem::Systemd => Ok(()),
                InitSystem::Unknown => Err(RegentError::IncompatibleHost(
                    "systemctl requires systemd but init system could not be detected".to_string(),
                )),
            },
            #[cfg(feature = "windows")]
            OsKind::Windows(_) => Ok(()),
            incompatible_os_kind => Err(RegentError::IncompatibleHost(format!(
                "Host is {:?} but service management is only supported on Linux with systemd or Windows (with windows feature)",
                incompatible_os_kind
            ))),
        }
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for ServiceOperation {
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
                let cmd = match &self.operation {
                    ServiceInternalOperation::Start(s) => format!("net start {}", s),
                    ServiceInternalOperation::Stop(s) => format!("net stop {}", s),
                    ServiceInternalOperation::Restart(s) => {
                        // Windows doesn't have a direct restart command, we stop then start
                        format!("net stop {} && net start {}", s, s)
                    }
                    ServiceInternalOperation::Reload(s) => {
                        // Windows doesn't have a direct reload command
                        // This might not be supported for all services
                        format!("sc control {} 128", s) // Sends a reload parameter, but not all services support this
                    }
                    ServiceInternalOperation::Enable(s) => {
                        format!("sc config {} start= auto", s)
                    }
                    ServiceInternalOperation::Disable(s) => {
                        format!("sc config {} start= disabled", s)
                    }
                };

                let result = transport.run_windows_command(&cmd).await;

                match result {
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
            OsKind::Linux(_) => {
                let cmd = match &self.operation {
                    ServiceInternalOperation::Start(s) => format!("systemctl start {}", s),
                    ServiceInternalOperation::Stop(s) => format!("systemctl stop {}", s),
                    ServiceInternalOperation::Restart(s) => format!("systemctl restart {}", s),
                    ServiceInternalOperation::Reload(s) => format!("systemctl reload {}", s),
                    ServiceInternalOperation::Enable(s) => format!("systemctl enable {}", s),
                    ServiceInternalOperation::Disable(s) => format!("systemctl disable {}", s),
                };

                let result = transport.run_command(&cmd, &self.r#become).await;

                match result {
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
            OsKind::FreeBsd(_) | OsKind::MacOs(_) | OsKind::Unknown => {
                Err(RegentError::FailedDryRunEvaluation(format!(
                    "Service management is not supported on {:?}",
                    os_kind
                )))
            }
        }
    }
}

async fn service_is_active<Handler: Transport>(
    transport: &mut Handler,
    name: &str,
) -> Result<ServiceActivityStatus, String> {
    match transport
        .run_command(&format!("systemctl is-active {}", name), &Become::None)
        .await
    {
        Ok(r) => match r.return_code {
            0 => Ok(ServiceActivityStatus::Active),
            3 => Ok(ServiceActivityStatus::Inactive),
            4 => Ok(ServiceActivityStatus::ServiceNotFound),
            _ => Ok(ServiceActivityStatus::UnsupportedCase(format!("{:?}", r))),
        },
        Err(e) => Err(format!("Unable to check active state of {}: {:?}", name, e)),
    }
}

async fn service_is_enabled<Handler: Transport>(
    transport: &mut Handler,
    name: &str,
) -> Result<ServiceEnablingStatus, String> {
    match transport
        .run_command(&format!("systemctl is-enabled {}", name), &Become::None)
        .await
    {
        Ok(r) => match r.return_code {
            0 => Ok(ServiceEnablingStatus::Enabled),
            1 | 3 => Ok(ServiceEnablingStatus::Disabled),
            4 => Ok(ServiceEnablingStatus::ServiceNotFound),
            _ => Ok(ServiceEnablingStatus::UnsupportedCase(format!("{:?}", r))),
        },
        Err(e) => Err(format!(
            "Unable to check enabled state of {}: {:?}",
            name, e
        )),
    }
}

#[cfg(feature = "windows")]
async fn windows_service_is_active<Handler: Transport>(
    transport: &mut Handler,
    name: &str,
) -> Result<ServiceActivityStatus, String> {
    match transport
        .run_windows_command(&format!("sc query {}", name))
        .await
    {
        Ok(r) => {
            // sc query returns 0 for success, but we need to parse the output
            // The output contains "STATE" line which shows the service state
            if r.return_code != 0 {
                // Service might not exist or other error
                if r.stdout.contains("does not exist") || r.stderr.contains("does not exist") {
                    return Ok(ServiceActivityStatus::ServiceNotFound);
                } else {
                    return Ok(ServiceActivityStatus::UnsupportedCase(format!(
                        "Unable to check service enabling status (command issue): {:?}",
                        r
                    )));
                }
            }

            // Parse the output for service state
            // Looking for lines like: "STATE              : 4  RUNNING"
            let output = r.stdout.to_lowercase();
            if output.contains("running") {
                Ok(ServiceActivityStatus::Active)
            } else if output.contains("stopped") || output.contains("pending") {
                Ok(ServiceActivityStatus::Inactive)
            } else {
                Ok(ServiceActivityStatus::UnsupportedCase(format!(
                    "Unable to check service activity (output parsing issue): {:?}",
                    r
                )))
            }
        }
        Err(e) => Err(format!("Unable to check active state of {}: {:?}", name, e)),
    }
}

#[cfg(feature = "windows")]
async fn windows_service_is_enabled<Handler: Transport>(
    transport: &mut Handler,
    name: &str,
) -> Result<ServiceEnablingStatus, String> {
    match transport
        .run_windows_command(&format!("sc qc {}", name))
        .await
    {
        Ok(r) => {
            // sc qc (query configuration) returns information about the service
            // We need to look for the START_TYPE line
            if r.return_code != 0 {
                if r.stdout.contains("does not exist") || r.stderr.contains("does not exist") {
                    return Ok(ServiceEnablingStatus::ServiceNotFound);
                } else {
                    return Ok(ServiceEnablingStatus::UnsupportedCase(format!(
                        "Unable to check service enabling status (command issue): {:?}",
                        r
                    )));
                }
            }

            // Parse the output for start type
            // Looking for lines like: "START_TYPE       : 2   AUTO_START"
            let output = r.stdout.to_lowercase();
            if output.contains("auto_start") || output.contains("2") {
                Ok(ServiceEnablingStatus::Enabled)
            } else if output.contains("disabled") || output.contains("3") || output.contains("4") {
                Ok(ServiceEnablingStatus::Disabled)
            } else {
                Ok(ServiceEnablingStatus::UnsupportedCase(format!(
                    "Unable to check service enabling status (output parsing issue): {:?}",
                    r
                )))
            }
        }
        Err(e) => Err(format!(
            "Unable to check enabled state of {}: {:?}",
            name, e
        )),
    }
}

enum ServiceActivityStatus {
    Active,
    Inactive,
    ServiceNotFound,
    UnsupportedCase(String),
}

enum ServiceEnablingStatus {
    Enabled,
    Disabled,
    ServiceNotFound,
    UnsupportedCase(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_service_module_block_from_yaml_str() {
        let raw = "---
- Name: nginx
  State: Started
  Enabled: true

- Name: nginx
  State: Stopped
  Enabled: false

- Name: nginx
  State: Started
  Enabled: true
  ReloadOn: [nginx config]
  RestartOn: [nginx package]

- Name: nginx
  Enabled: true
        ";
        let _: Vec<ServiceDesiredState> = yaml_serde::from_str(raw).unwrap();
    }

    #[test]
    fn named_constructors_match_explicit_state() {
        assert_eq!(
            ServiceDesiredState::started_and_enabled("nginx"),
            ServiceDesiredState::state("nginx", ServiceState::Started, true)
        );
        assert_eq!(
            ServiceDesiredState::started_and_disabled("nginx"),
            ServiceDesiredState::state("nginx", ServiceState::Started, false)
        );
        assert_eq!(
            ServiceDesiredState::stopped_and_enabled("nginx"),
            ServiceDesiredState::state("nginx", ServiceState::Stopped, true)
        );
        assert_eq!(
            ServiceDesiredState::stopped_and_disabled("nginx"),
            ServiceDesiredState::state("nginx", ServiceState::Stopped, false)
        );
        assert_eq!(
            ServiceDesiredState::disabled("nginx"),
            ServiceDesiredState::enabled("nginx", false)
        );
    }

    #[test]
    fn a_restart_wins_over_a_reload() {
        let nginx = ServiceDesiredState::started_and_enabled("nginx")
            .reload_on(&["config"])
            .restart_on(&["package"]);
        let changed = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();

        assert_eq!(nginx.triggered(&changed(&["users"])), None);
        assert_eq!(
            nginx.triggered(&changed(&["config"])),
            Some((
                ServiceInternalOperation::Reload("nginx".to_string()),
                vec!["config".to_string()]
            ))
        );
        assert_eq!(
            nginx.triggered(&changed(&["config", "package"])),
            Some((
                ServiceInternalOperation::Restart("nginx".to_string()),
                vec!["package".to_string()]
            ))
        );
    }

    #[test]
    fn subscriptions_need_a_started_service() {
        assert!(
            ServiceDesiredState::stopped_and_enabled("cups")
                .reload_on(&["config"])
                .check()
                .is_err()
        );
        assert!(
            ServiceDesiredState::enabled("cups", true)
                .restart_on(&["config"])
                .check()
                .is_err()
        );
        assert!(
            ServiceDesiredState::started_and_enabled("nginx")
                .reload_on(&["config"])
                .check()
                .is_ok()
        );
    }

    #[test]
    fn no_subscription_is_not_serialized() {
        let yaml =
            yaml_serde::to_string(&ServiceDesiredState::started_and_enabled("nginx")).unwrap();
        assert!(
            !yaml.contains("RestartOn") && !yaml.contains("ReloadOn") && !yaml.contains("Liveness"),
            "{yaml}"
        );
    }

    #[test]
    fn liveness_needs_a_started_service_it_can_restart() {
        use crate::state::attribute::probe::{Probe, TcpProbe};
        let tcp = || Liveness::any_of(vec![Probe::Tcp(TcpProbe::new("localhost", 80))]);
        assert!(
            ServiceDesiredState::started_and_enabled("web")
                .with_liveness(tcp())
                .check()
                .is_ok()
        );
        assert!(
            ServiceDesiredState::stopped_and_enabled("web")
                .with_liveness(tcp())
                .check()
                .is_err()
        );
        assert!(
            ServiceDesiredState::enabled("web", true)
                .with_liveness(tcp())
                .check()
                .is_err()
        );
        assert!(
            ServiceDesiredState::started_and_enabled("web")
                .with_liveness(tcp().with_on_failure(OnFailure::Recycle))
                .check()
                .is_err()
        );
        assert!(
            ServiceDesiredState::started_and_enabled("web")
                .with_liveness(tcp().with_on_failure(OnFailure::Runbook(
                    crate::runbook::RunbookCall::new("dump-then-restart")
                )))
                .check()
                .is_ok()
        );
        assert!(
            ServiceDesiredState::started_and_enabled("web")
                .with_liveness(Liveness::any_of(Vec::new()))
                .check()
                .is_err()
        );
    }

    #[test]
    fn unknown_keys_are_refused() {
        assert!(
            yaml_serde::from_str::<ServiceDesiredState>(
                "Name: x\nEnabled: true\nAction: Restarted\n"
            )
            .is_err()
        );
    }

    #[test]
    fn liveness_from_yaml_lengthens_the_timeout() {
        let service: ServiceDesiredState = yaml_serde::from_str(
            "Name: myapp\nState: Started\nEnabled: true\nLiveness:\n  AnyOf:\n    - !Http { Url: 'http://localhost:8080/ping', Status: [200] }\n    - !Tcp { Port: 8080, Timeout: 30s }\n  Timeout: 10s\n",
        )
        .unwrap();
        assert!(service.check().is_ok());
        assert_eq!(service.default_timeout(), Duration::from_secs(10 + 30 + 10));
        assert_eq!(
            ServiceDesiredState::started_and_enabled("myapp").default_timeout(),
            Duration::from_secs(10)
        );
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__system__service.rs"]
mod proto_conv;
