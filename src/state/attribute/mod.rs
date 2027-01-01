pub mod ai;
pub mod container;
pub mod gpu;
pub mod network;
pub mod observability;
pub mod package;
pub mod probe;
pub mod shared;
pub mod shell;
pub mod system;
pub mod utilities;
pub mod windows;

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tera::Context;
use tokio::time::Instant;
use tokio::time::{sleep, timeout as tokio_timeout};
use tracing::{debug, error, info};

use crate::engine::ansible::AnsibleTaskOperation;
use crate::error::RegentError;

/// Timeout configuration for an attribute
///
/// This enum ensures that timeout configurations are mutually exclusive at compile time.
/// Only one timeout source can be specified: a Duration, seconds, or milliseconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttributeTimeout {
    /// Use the default timeout from the attribute detail
    Default,
    /// Use a specific Duration
    Duration(Duration),
    /// Use seconds
    Seconds(u64),
    /// Use milliseconds
    Milliseconds(u64),
}

impl Default for AttributeTimeout {
    fn default() -> Self {
        AttributeTimeout::Default
    }
}
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::pool::{PoolCommand, PoolCommands};
use crate::hosts::privilege::Become;
use crate::runbook::{RunbookCall, RunbookOperation};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::ai::ollama::OllamaDesiredState;
use crate::state::attribute::ai::ollama::OllamaOperation;
use crate::state::attribute::ai::onnx::{OnnxDesiredState, OnnxOperation};
use crate::state::attribute::container::apptainer::ApptainerDesiredState;
use crate::state::attribute::container::apptainer::ApptainerOperation;
use crate::state::attribute::container::docker::DockerDesiredState;
use crate::state::attribute::container::docker::DockerOperation;
use crate::state::attribute::container::enroot::EnrootDesiredState;
use crate::state::attribute::container::enroot::EnrootOperation;
use crate::state::attribute::container::podman::PodmanDesiredState;
use crate::state::attribute::container::podman::PodmanOperation;
use crate::state::attribute::gpu::apple_mps::{AppleMpsDesiredState, AppleMpsOperation};
use crate::state::attribute::gpu::nvidia_container_toolkit::NvidiaContainerToolkitDesiredState;
use crate::state::attribute::gpu::nvidia_container_toolkit::NvidiaContainerToolkitOperation;
use crate::state::attribute::gpu::nvidia_driver::NvidiaDriverDesiredState;
use crate::state::attribute::gpu::nvidia_driver::NvidiaDriverOperation;
use crate::state::attribute::network::dhcp::DhcpDesiredState;
use crate::state::attribute::network::dns::DnsDesiredState;
use crate::state::attribute::network::dns::DnsOperation;
use crate::state::attribute::network::iptables::IptablesDesiredState;
use crate::state::attribute::network::iptables::IptablesOperation;
use crate::state::attribute::observability::{
    AlloyDesiredState, AlloyOperation, FluentBitDesiredState, FluentBitOperation,
    NodeExporterDesiredState, NodeExporterOperation, OtelCollectorDesiredState,
    OtelCollectorOperation,
};
use crate::state::attribute::package::apt::AptDesiredState;
use crate::state::attribute::package::apt::AptOperation;
use crate::state::attribute::package::apt_repo::AptRepoDesiredState;
use crate::state::attribute::package::apt_repo::AptRepoOperation;
use crate::state::attribute::package::dnf_repo::DnfRepoDesiredState;
use crate::state::attribute::package::dnf_repo::DnfRepoOperation;
use crate::state::attribute::package::yumdnf::YumDnfDesiredState;
use crate::state::attribute::package::yumdnf::YumDnfOperation;
use crate::state::attribute::probe::group::ProbeGroup;
use crate::state::attribute::probe::liveness::{Liveness, OnFailure};
use crate::state::attribute::probe::{CommandProbe, HttpProbe, TcpProbe};
use crate::state::attribute::shell::command::CommandOperation;
use crate::state::attribute::system::cron::CronDesiredState;
use crate::state::attribute::system::cron::CronOperation;
use crate::state::attribute::system::group::GroupDesiredState;
use crate::state::attribute::system::group::GroupOperation;
use crate::state::attribute::system::hostname::HostnameDesiredState;
use crate::state::attribute::system::hostname::HostnameOperation;
use crate::state::attribute::system::service::ServiceDesiredState;
use crate::state::attribute::system::service::ServiceOperation;
use crate::state::attribute::system::storage::StorageDesiredState;
use crate::state::attribute::system::storage::StorageOperation;
use crate::state::attribute::system::user::UserDesiredState;
use crate::state::attribute::system::user::UserOperation;
use crate::state::attribute::utilities::debug::DebugDesiredState;
use crate::state::attribute::utilities::debug::DebugOperation;
use crate::state::attribute::utilities::lineinfile::LineInFileDesiredState;
use crate::state::attribute::utilities::lineinfile::LineInFileOperation;
use crate::state::attribute::utilities::ping::PingDesiredState;
use crate::state::attribute::utilities::ping::PingOperation;
use crate::state::attribute::utilities::template::TemplateDesiredState;
use crate::state::attribute::utilities::template::TemplateOperation;
use crate::state::attribute::windows::feature::{
    WindowsFeatureDesiredState, WindowsFeatureOperation,
};
use crate::state::attribute::windows::iis_app_pool::{IisAppPoolDesiredState, IisAppPoolOperation};
use crate::state::attribute::windows::iis_site::{IisSiteDesiredState, IisSiteOperation};
use crate::state::compliance::AttributeComplianceAssessment;
use crate::state::compliance::AttributeComplianceResult;
use crate::state::compliance::AttributeComplianceStatus;
use crate::{
    hosts::managed_host::{ApplyDesiredState, AssessCompliance, RetryDelay, Timeout},
    hosts::transports::Transport,
    state::attribute::package::pacman::{PacmanDesiredState, PacmanOperation},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Attribute {
    pub name: Option<String>,
    pub r#become: Become,
    detail: AttributeDetail,
    #[serde(default)]
    #[serde(with = "humantime_serde")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    timeout: Option<Duration>,
    /// Extra assessments while non-compliant, before deciding (first
    /// assessment and re-check alike), like Ansible's `retries`.
    #[serde(default, skip_serializing_if = "is_zero")]
    retries: u32,
    /// Wait between two assessments of `retries` (default: the attribute
    /// detail's own, see [`RetryDelay`]).
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    delay: Option<Duration>,
    /// Assess again after a remediation (default `true`): the remediation
    /// counts as done only when the re-check finds the attribute compliant.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    recheck: bool,
    /// What remediates it instead of its built-in remediation:
    /// `Remediate: !Runbook { Name, Inputs }`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remediate: Option<Remediate>,
    /// Failed remediations in a row after which an Apply stops remediating
    /// it (default 3, `0` = no limit; see [`crate::runbook::history`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remediation_limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Remediate {
    Runbook(RunbookCall),
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

fn yes() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

impl Attribute {
    pub fn from(
        detail: AttributeDetail,
        r#become: Become,
        name: Option<String>,
        timeout: Option<Duration>,
    ) -> Attribute {
        Attribute {
            r#become,
            detail,
            name,
            timeout,
            retries: 0,
            delay: None,
            recheck: true,
            remediate: None,
            remediation_limit: None,
        }
    }

    /// Remediate it with a runbook instead of its built-in remediation.
    pub fn with_runbook(mut self, call: RunbookCall) -> Self {
        self.remediate = Some(Remediate::Runbook(call));
        self
    }

    pub fn with_remediation_limit(mut self, limit: u32) -> Self {
        self.remediation_limit = Some(limit);
        self
    }

    pub fn remediation_limit(&self) -> u32 {
        self.remediation_limit
            .unwrap_or(crate::runbook::history::DEFAULT_REMEDIATION_LIMIT)
    }

    /// The runbook remediating it, if any.
    pub fn runbook(&self) -> Option<&RunbookCall> {
        match &self.remediate {
            Some(Remediate::Runbook(call)) => Some(call),
            None => None,
        }
    }

    /// Every runbook it may run: `Remediate`'s, then its `Liveness`'s
    /// `OnFailure: !Runbook` (unless `Remediate` takes every remediation).
    pub fn runbook_calls(&self) -> Vec<&RunbookCall> {
        if let Some(call) = self.runbook() {
            return vec![call];
        }
        match self.liveness().map(|liveness| liveness.on_failure()) {
            Some(OnFailure::Runbook(call)) => vec![call],
            _ => Vec::new(),
        }
    }

    fn liveness(&self) -> Option<&Liveness> {
        match &self.detail {
            AttributeDetail::Service(service) => service.liveness(),
            AttributeDetail::IisAppPool(pool) => pool.liveness.as_ref(),
            _ => None,
        }
    }

    /// Whether assessing it runs commands of the user, which may change the
    /// host.
    pub(crate) fn assessment_may_change_the_host(&self) -> bool {
        match &self.detail {
            AttributeDetail::CommandCheck(_) => true,
            AttributeDetail::ProbeCheck(group) => group.runs_commands(),
            _ => self.liveness().is_some_and(Liveness::runs_commands),
        }
    }

    /// How its remediation failures are counted: its `Name`, else
    /// `#<index>`.
    pub fn history_key(&self, index: usize) -> String {
        match &self.name {
            Some(name) => name.clone(),
            None => format!("#{index}"),
        }
    }

    /// The earlier attributes (by `Name`) it reloads or restarts after
    /// (`RestartOn` / `ReloadOn`).
    pub fn subscriptions(&self) -> Vec<&String> {
        match &self.detail {
            AttributeDetail::Service(service) => service.subscriptions().collect(),
            AttributeDetail::IisAppPool(pool) => pool.subscriptions().collect(),
            _ => Vec::new(),
        }
    }

    /// The remediation due because `changed` attributes were remediated
    /// earlier in this Apply, with the names behind it.
    pub fn triggered(&self, changed: &[String]) -> Option<(Remediation, Vec<String>)> {
        match &self.detail {
            AttributeDetail::Service(service) => {
                service.triggered(changed).map(|(operation, by)| {
                    (
                        Remediation::Service(ServiceOperation::new(
                            operation,
                            self.r#become.clone(),
                        )),
                        by,
                    )
                })
            }
            AttributeDetail::IisAppPool(pool) => pool.triggered(changed).map(|(operation, by)| {
                (
                    Remediation::IisAppPool(IisAppPoolOperation::new(operation)),
                    by,
                )
            }),
            _ => None,
        }
    }

    pub fn retries(&self) -> u32 {
        self.retries
    }

    pub fn delay(&self) -> Duration {
        match self.delay {
            Some(delay) => delay,
            None => self.detail.default_delay(),
        }
    }

    pub fn rechecks(&self) -> bool {
        self.recheck
    }

    /// A check (`HttpCheck`, `TcpCheck`, `CommandCheck`, `ProbeCheck`): no built-in
    /// remediation, so an Apply leaves it non-compliant rather than failed.
    pub fn is_check(&self) -> bool {
        self.remediate.is_none()
            && matches!(
                self.detail,
                AttributeDetail::HttpCheck(_)
                    | AttributeDetail::TcpCheck(_)
                    | AttributeDetail::CommandCheck(_)
                    | AttributeDetail::ProbeCheck(_)
            )
    }

    pub fn with_retries(mut self, retries: u32, delay: Option<Duration>) -> Self {
        self.retries = retries;
        self.delay = delay;
        self
    }

    pub fn with_recheck(mut self, recheck: bool) -> Self {
        self.recheck = recheck;
        self
    }

    pub fn name(&self) -> String {
        match self.name {
            Some(ref name) => name.clone(),
            None => match self.detail {
                AttributeDetail::Apt(_) => "Apt".to_string(),
                AttributeDetail::AptRepo(_) => "AptRepo".to_string(),
                AttributeDetail::YumDnf(_) => "YumDnf".to_string(),
                AttributeDetail::DnfRepo(_) => "DnfRepo".to_string(),
                AttributeDetail::Dns(_) => "Dns".to_string(),
                AttributeDetail::Dhcp(_) => "Dhcp".to_string(),
                AttributeDetail::Pacman(_) => "Pacman".to_string(),
                AttributeDetail::Service(_) => "Service".to_string(),
                AttributeDetail::HttpCheck(_) => "HttpCheck".to_string(),
                AttributeDetail::TcpCheck(_) => "TcpCheck".to_string(),
                AttributeDetail::CommandCheck(_) => "CommandCheck".to_string(),
                AttributeDetail::ProbeCheck(_) => "ProbeCheck".to_string(),
                AttributeDetail::LineInFile(_) => "LineInFile".to_string(),
                AttributeDetail::Ping(_) => "Ping".to_string(),
                AttributeDetail::Debug(_) => "Debug".to_string(),
                AttributeDetail::User(_) => "User".to_string(),
                AttributeDetail::Group(_) => "Group".to_string(),
                AttributeDetail::Cron(_) => "Cron".to_string(),
                AttributeDetail::Hostname(_) => "Hostname".to_string(),
                AttributeDetail::Iptables(_) => "Iptables".to_string(),
                AttributeDetail::Ollama(_) => "Ollama".to_string(),
                AttributeDetail::Onnx(_) => "Onnx".to_string(),
                AttributeDetail::Template(_) => "Template".to_string(),
                AttributeDetail::Docker(_) => "Docker".to_string(),
                AttributeDetail::Podman(_) => "Podman".to_string(),
                AttributeDetail::Apptainer(_) => "Apptainer".to_string(),
                AttributeDetail::Enroot(_) => "Enroot".to_string(),
                AttributeDetail::NvidiaDriver(_) => "NvidiaDriver".to_string(),
                AttributeDetail::NvidiaContainerToolkit(_) => "NvidiaContainerToolkit".to_string(),
                AttributeDetail::AppleMps(_) => "AppleMps".to_string(),
                AttributeDetail::Storage(_) => "Storage".to_string(),
                AttributeDetail::FluentBit(_) => "FluentBit".to_string(),
                AttributeDetail::NodeExporter(_) => "NodeExporter".to_string(),
                AttributeDetail::OtelCollector(_) => "OtelCollector".to_string(),
                AttributeDetail::Alloy(_) => "Alloy".to_string(),
                AttributeDetail::IisAppPool(_) => "IisAppPool".to_string(),
                AttributeDetail::IisSite(_) => "IisSite".to_string(),
                AttributeDetail::WindowsFeature(_) => "WindowsFeature".to_string(),
            },
        }
    }

    pub fn consider_context(&self, context: &Context) -> Result<Attribute, RegentError> {
        // To have the template engine work, we serialize the Attribute, run the template engine, then deserialize
        // TODO : is the best way ?

        // Making use of template engine to consider dynamic variables (HostVars, GlobalVars...)
        let serialized_self = match serde_json::to_string(self) {
            Ok(serialized_self) => serialized_self,
            Err(details) => {
                // Shall never happen as self implements the Serialize trait
                return Err(RegentError::InternalLogicError(format!(
                    "Attribute tried to serialize self but failed : {}",
                    details
                )));
            }
        };

        let context_wise_serialized_self =
            match tera::Tera::one_off(serialized_self.as_str(), context, true) {
                Ok(context_aware_attribute) => context_aware_attribute,
                Err(details) => {
                    return Err(RegentError::FailureToConsiderContext(format!(
                        "Failed to consider dynamic context : {}",
                        details
                    )));
                }
            };
        match serde_json::from_str::<Attribute>(&context_wise_serialized_self) {
            Ok(context_aware_attribute) => {
                // Validate the configuration after template rendering to ensure
                // that template variables produced valid configuration
                context_aware_attribute.check().map_err(|e| {
                    RegentError::FailureToConsiderContext(format!(
                        "Post-template validation failed: {}",
                        e
                    ))
                })?;
                Ok(context_aware_attribute)
            }
            Err(detail) => Err(RegentError::FailureToConsiderContext(format!("{}", detail))),
        }
    }

    /// Result because the assessment might fail. If it succeeds, it will return either None (AKA already compliant) or Some(Vec of Remediation) (AKA what shall be done to apply the desired state).
    pub async fn assess<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        let assessment = self
            .detail
            .assess(
                transport,
                host_facts,
                &self.r#become,
                optional_secret_provider,
                self.timeout(),
            )
            .await;
        let Some(call) = self.runbook() else {
            return match assessment {
                Ok(AttributeComplianceAssessment::NonCompliant(remediations)) => {
                    RemediationsList::from(
                        remediations
                            .into_inner()
                            .into_iter()
                            .map(|remediation| match remediation {
                                Remediation::Runbook(mut operation)
                                    if operation.attribute.is_empty() =>
                                {
                                    operation.attribute = self.name();
                                    Remediation::Runbook(operation)
                                }
                                other => other,
                            })
                            .collect(),
                    )
                    .map(AttributeComplianceAssessment::NonCompliant)
                }
                other => other,
            };
        };
        let check_output = match assessment {
            Ok(AttributeComplianceAssessment::NonCompliantFatal(details)) => details,
            Ok(AttributeComplianceAssessment::NonCompliant(remediations)) => format!(
                "would {}",
                remediations
                    .iter()
                    .map(|remediation| remediation.display())
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            other => return other,
        };
        RemediationsList::from(vec![Remediation::Runbook(RunbookOperation {
            runbook: call.name.clone(),
            inputs: call.inputs.clone(),
            attribute: self.name(),
            check_output: Some(check_output),
        })])
        .map(AttributeComplianceAssessment::NonCompliant)
    }

    pub async fn apply_desired_state<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceResult, RegentError> {
        self.detail
            .apply_desired_state(
                transport,
                host_facts,
                &self.r#become,
                optional_secret_provider,
                self.timeout(),
            )
            .await
    }

    pub(crate) fn pool_commands(&self, host_facts: &Option<HostFacts>) -> Vec<PoolCommand> {
        self.detail.pool_commands(host_facts, &self.r#become)
    }

    pub fn check(&self) -> Result<(), RegentError> {
        self.detail.check()
    }

    pub fn timeout(&self) -> Duration {
        match self.timeout {
            Some(duration) => duration,
            None => self.detail.default_timeout(),
        }
    }

    // Convenience methods for attributes building

    /// Set a timeout using a Duration
    pub fn with_timeout(mut self, user_defined_timeout: Duration) -> Self {
        self.timeout = Some(user_defined_timeout);
        self
    }

    pub fn apt(details: AptDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Apt(details), r#become, name, None)
    }

    pub fn pacman(
        details: PacmanDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Pacman(details), r#become, name, None)
    }

    pub fn yumdnf(
        details: YumDnfDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::YumDnf(details), r#become, name, None)
    }

    /// A probe as an attribute, without built-in remediation (see [`probe::check`]).
    pub fn http_check(details: HttpProbe, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::HttpCheck(details), r#become, name, None)
    }

    /// A probe as an attribute, without built-in remediation (see [`probe::check`]).
    pub fn tcp_check(details: TcpProbe, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::TcpCheck(details), r#become, name, None)
    }

    /// A probe as an attribute, without built-in remediation (see [`probe::check`]).
    pub fn command_check(
        details: CommandProbe,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::CommandCheck(details), r#become, name, None)
    }

    /// A group of probes as an attribute (see [`probe::group`]).
    pub fn probe_check(details: ProbeGroup, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::ProbeCheck(details), r#become, name, None)
    }

    pub fn service(
        details: ServiceDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Service(details), r#become, name, None)
    }

    pub fn debug(details: DebugDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Debug(details), r#become, name, None)
    }

    pub fn lineinfile(
        details: LineInFileDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::LineInFile(details), r#become, name, None)
    }

    pub fn ping(details: PingDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Ping(details), r#become, name, None)
    }

    pub fn user(details: UserDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::User(details), r#become, name, None)
    }

    pub fn group(details: GroupDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Group(details), r#become, name, None)
    }

    pub fn cron(details: CronDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Cron(details), r#become, name, None)
    }

    pub fn hostname(
        details: HostnameDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Hostname(details), r#become, name, None)
    }

    pub fn apt_repo(
        details: AptRepoDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::AptRepo(details), r#become, name, None)
    }

    pub fn dnf_repo(
        details: DnfRepoDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::DnfRepo(details), r#become, name, None)
    }

    pub fn dns(details: DnsDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Dns(details), r#become, name, None)
    }

    pub fn dhcp(details: DhcpDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Dhcp(details), r#become, name, None)
    }

    pub fn iptables(
        details: IptablesDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Iptables(details), r#become, name, None)
    }

    pub fn ollama(
        details: OllamaDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Ollama(details), r#become, name, None) // Used 'timeout' in 'from' method
    }

    pub fn onnx(details: OnnxDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Onnx(details), r#become, name, None)
    }

    pub fn template(
        details: TemplateDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Template(details), r#become, name, None)
    }

    pub fn docker(
        details: DockerDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Docker(details), r#become, name, None)
    }

    pub fn podman(
        details: PodmanDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Podman(details), r#become, name, None)
    }

    pub fn apptainer(
        details: ApptainerDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Apptainer(details), r#become, name, None)
    }

    pub fn enroot(
        details: EnrootDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Enroot(details), r#become, name, None)
    }
    pub fn nvidia_driver(
        details: NvidiaDriverDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::NvidiaDriver(details), r#become, name, None)
    }
    pub fn nvidia_container_toolkit(
        details: NvidiaContainerToolkitDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(
            AttributeDetail::NvidiaContainerToolkit(details),
            r#become,
            name,
            None,
        )
    }

    pub fn apple_mps(
        details: AppleMpsDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::AppleMps(details), r#become, name, None)
    }

    pub fn storage(
        details: StorageDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::Storage(details), r#become, name, None)
    }
    pub fn fluentbit(
        details: FluentBitDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::FluentBit(details), r#become, name, None)
    }
    pub fn node_exporter(
        details: NodeExporterDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(AttributeDetail::NodeExporter(details), r#become, name, None)
    }
    pub fn otel_collector(
        details: OtelCollectorDesiredState,
        r#become: Become,
        name: Option<String>,
    ) -> Attribute {
        Attribute::from(
            AttributeDetail::OtelCollector(details),
            r#become,
            name,
            None,
        )
    }
    pub fn alloy(details: AlloyDesiredState, r#become: Become, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::Alloy(details), r#become, name, None)
    }

    /// An IIS application pool (Windows hosts, see [`windows::iis_app_pool`]).
    pub fn iis_app_pool(details: IisAppPoolDesiredState, name: Option<String>) -> Attribute {
        Attribute::from(
            AttributeDetail::IisAppPool(details),
            Become::None,
            name,
            None,
        )
    }

    /// An IIS site (Windows hosts, see [`windows::iis_site`]).
    pub fn iis_site(details: IisSiteDesiredState, name: Option<String>) -> Attribute {
        Attribute::from(AttributeDetail::IisSite(details), Become::None, name, None)
    }

    /// A Windows feature (Windows hosts, see [`windows::feature`]).
    pub fn windows_feature(details: WindowsFeatureDesiredState, name: Option<String>) -> Attribute {
        Attribute::from(
            AttributeDetail::WindowsFeature(details),
            Become::None,
            name,
            None,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AttributeDetail {
    Apt(AptDesiredState),
    AptRepo(AptRepoDesiredState),
    YumDnf(YumDnfDesiredState),
    DnfRepo(DnfRepoDesiredState),
    Dns(DnsDesiredState),
    Dhcp(DhcpDesiredState),
    Pacman(PacmanDesiredState),
    LineInFile(LineInFileDesiredState),
    Debug(DebugDesiredState),
    Ping(PingDesiredState),
    Service(ServiceDesiredState),
    HttpCheck(HttpProbe),
    TcpCheck(TcpProbe),
    CommandCheck(CommandProbe),
    ProbeCheck(ProbeGroup),
    User(UserDesiredState),
    Group(GroupDesiredState),
    Cron(CronDesiredState),
    Hostname(HostnameDesiredState),
    Iptables(IptablesDesiredState),
    Ollama(OllamaDesiredState),
    Onnx(OnnxDesiredState),
    Template(TemplateDesiredState),
    Docker(DockerDesiredState),
    Podman(PodmanDesiredState),
    Apptainer(ApptainerDesiredState),
    Enroot(EnrootDesiredState),
    NvidiaDriver(NvidiaDriverDesiredState),
    NvidiaContainerToolkit(NvidiaContainerToolkitDesiredState),
    AppleMps(AppleMpsDesiredState),
    Storage(StorageDesiredState),
    FluentBit(FluentBitDesiredState),
    NodeExporter(NodeExporterDesiredState),
    OtelCollector(OtelCollectorDesiredState),
    Alloy(AlloyDesiredState),
    IisAppPool(IisAppPoolDesiredState),
    IisSite(IisSiteDesiredState),
    WindowsFeature(WindowsFeatureDesiredState),
}

impl AttributeDetail {
    pub fn default_timeout(&self) -> Duration {
        match self {
            AttributeDetail::Apt(details) => details.default_timeout(),
            AttributeDetail::AptRepo(details) => details.default_timeout(),
            AttributeDetail::YumDnf(details) => details.default_timeout(),
            AttributeDetail::DnfRepo(details) => details.default_timeout(),
            AttributeDetail::Dns(details) => details.default_timeout(),
            AttributeDetail::Dhcp(details) => details.default_timeout(),
            AttributeDetail::Pacman(details) => details.default_timeout(),
            AttributeDetail::LineInFile(details) => details.default_timeout(),
            AttributeDetail::Debug(details) => details.default_timeout(),
            AttributeDetail::Ping(details) => details.default_timeout(),
            AttributeDetail::Service(details) => details.default_timeout(),
            AttributeDetail::HttpCheck(details) => details.default_timeout(),
            AttributeDetail::TcpCheck(details) => details.default_timeout(),
            AttributeDetail::CommandCheck(details) => details.default_timeout(),
            AttributeDetail::ProbeCheck(details) => details.default_timeout(),
            AttributeDetail::User(details) => details.default_timeout(),
            AttributeDetail::Group(details) => details.default_timeout(),
            AttributeDetail::Cron(details) => details.default_timeout(),
            AttributeDetail::Hostname(details) => details.default_timeout(),
            AttributeDetail::Iptables(details) => details.default_timeout(),
            AttributeDetail::Ollama(details) => details.default_timeout(),
            AttributeDetail::Onnx(details) => details.default_timeout(),
            AttributeDetail::Template(details) => details.default_timeout(),
            AttributeDetail::Docker(details) => details.default_timeout(),
            AttributeDetail::Podman(details) => details.default_timeout(),
            AttributeDetail::Apptainer(details) => details.default_timeout(),
            AttributeDetail::Enroot(details) => details.default_timeout(),
            AttributeDetail::NvidiaDriver(details) => details.default_timeout(),
            AttributeDetail::NvidiaContainerToolkit(details) => details.default_timeout(),
            AttributeDetail::AppleMps(details) => details.default_timeout(),
            AttributeDetail::Storage(details) => details.default_timeout(),
            AttributeDetail::FluentBit(details) => details.default_timeout(),
            AttributeDetail::NodeExporter(details) => details.default_timeout(),
            AttributeDetail::OtelCollector(details) => details.default_timeout(),
            AttributeDetail::Alloy(details) => details.default_timeout(),
            AttributeDetail::IisAppPool(details) => details.default_timeout(),
            AttributeDetail::IisSite(details) => details.default_timeout(),
            AttributeDetail::WindowsFeature(details) => details.default_timeout(),
        }
    }

    /// Wait between two assessments of `Retries` when the attribute sets
    /// no `Delay` (see [`RetryDelay`]).
    pub fn default_delay(&self) -> Duration {
        match self {
            AttributeDetail::Apt(details) => details.default_delay(),
            AttributeDetail::AptRepo(details) => details.default_delay(),
            AttributeDetail::YumDnf(details) => details.default_delay(),
            AttributeDetail::DnfRepo(details) => details.default_delay(),
            AttributeDetail::Dns(details) => details.default_delay(),
            AttributeDetail::Dhcp(details) => details.default_delay(),
            AttributeDetail::Pacman(details) => details.default_delay(),
            AttributeDetail::LineInFile(details) => details.default_delay(),
            AttributeDetail::Debug(details) => details.default_delay(),
            AttributeDetail::Ping(details) => details.default_delay(),
            AttributeDetail::Service(details) => details.default_delay(),
            AttributeDetail::HttpCheck(details) => details.default_delay(),
            AttributeDetail::TcpCheck(details) => details.default_delay(),
            AttributeDetail::CommandCheck(details) => details.default_delay(),
            AttributeDetail::ProbeCheck(details) => details.default_delay(),
            AttributeDetail::User(details) => details.default_delay(),
            AttributeDetail::Group(details) => details.default_delay(),
            AttributeDetail::Cron(details) => details.default_delay(),
            AttributeDetail::Hostname(details) => details.default_delay(),
            AttributeDetail::Iptables(details) => details.default_delay(),
            AttributeDetail::Ollama(details) => details.default_delay(),
            AttributeDetail::Onnx(details) => details.default_delay(),
            AttributeDetail::Template(details) => details.default_delay(),
            AttributeDetail::Docker(details) => details.default_delay(),
            AttributeDetail::Podman(details) => details.default_delay(),
            AttributeDetail::Apptainer(details) => details.default_delay(),
            AttributeDetail::Enroot(details) => details.default_delay(),
            AttributeDetail::NvidiaDriver(details) => details.default_delay(),
            AttributeDetail::NvidiaContainerToolkit(details) => details.default_delay(),
            AttributeDetail::AppleMps(details) => details.default_delay(),
            AttributeDetail::Storage(details) => details.default_delay(),
            AttributeDetail::FluentBit(details) => details.default_delay(),
            AttributeDetail::NodeExporter(details) => details.default_delay(),
            AttributeDetail::OtelCollector(details) => details.default_delay(),
            AttributeDetail::Alloy(details) => details.default_delay(),
            AttributeDetail::IisAppPool(details) => details.default_delay(),
            AttributeDetail::IisSite(details) => details.default_delay(),
            AttributeDetail::WindowsFeature(details) => details.default_delay(),
        }
    }

    pub async fn assess<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
        timeout_duration: Duration,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        match tokio_timeout(
            timeout_duration,
            self.raw_assess(transport, host_facts, r#become, optional_secret_provider),
        )
        .await
        {
            Ok(raw_assesment_result) => raw_assesment_result,
            Err(_details) => {
                error!(timeout = ?timeout_duration, "Timeout elapsed");
                return Err(RegentError::TimeOutReached(format!(
                    "Timeout elapsed ({} ms) trying to assess compliance",
                    timeout_duration.as_millis()
                )));
            }
        }
    }

    /// Commands for the answer pool; none for the attributes that do not use it.
    pub(crate) fn pool_commands(
        &self,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
    ) -> Vec<PoolCommand> {
        match self {
            AttributeDetail::Apt(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::YumDnf(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::Pacman(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::Service(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::Template(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::LineInFile(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::User(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::Group(details) => details.pool_commands(host_facts, r#become),
            AttributeDetail::Hostname(details) => details.pool_commands(host_facts, r#become),
            _ => Vec::new(),
        }
    }

    pub async fn raw_assess<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        match self {
            AttributeDetail::Apt(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::AptRepo(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::YumDnf(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::DnfRepo(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Dns(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Dhcp(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Pacman(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::LineInFile(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Debug(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Ping(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Service(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::HttpCheck(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::TcpCheck(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::CommandCheck(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::ProbeCheck(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::User(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Group(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Cron(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Hostname(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Iptables(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Ollama(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Onnx(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Template(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Docker(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Podman(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Apptainer(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Enroot(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::NvidiaDriver(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::NvidiaContainerToolkit(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::AppleMps(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Storage(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::FluentBit(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::NodeExporter(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::OtelCollector(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::Alloy(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::IisAppPool(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::IisSite(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
            AttributeDetail::WindowsFeature(desired_state_criteria) => {
                desired_state_criteria
                    .assess_compliance(transport, host_facts, r#become, optional_secret_provider)
                    .await
            }
        }
    }

    pub async fn apply_desired_state<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
        timeout_duration: Duration,
    ) -> Result<AttributeComplianceResult, RegentError> {
        let raw_assesment_result = match tokio_timeout(
            timeout_duration,
            self.raw_assess(transport, host_facts, r#become, optional_secret_provider),
        )
        .await
        {
            Ok(raw_assesment_result) => raw_assesment_result,
            Err(_details) => {
                error!(timeout = ?timeout_duration, "Timeout elapsed");
                return Err(RegentError::TimeOutReached(format!(
                    "Timeout elapsed ({} ms) trying to assess compliance",
                    timeout_duration.as_millis()
                )));
            }
        };
        match raw_assesment_result {
            Ok(attribute_compliance) => {
                info!(timeout = ?timeout_duration, "Start of apply try");
                match tokio_timeout(
                    timeout_duration,
                    self.raw_apply_desired_state(
                        transport,
                        host_facts,
                        r#become,
                        optional_secret_provider,
                        attribute_compliance,
                    ),
                )
                .await
                {
                    Ok(raw_apply_result) => raw_apply_result,
                    Err(_details) => {
                        error!(timeout = ?timeout_duration, "Timeout elapsed");
                        return Err(RegentError::TimeOutReached(format!(
                            "Timeout elapsed ({} ms) trying to assess compliance",
                            timeout_duration.as_millis()
                        )));
                    }
                }
            }
            Err(details) => Err(details),
        }
    }

    pub async fn raw_apply_desired_state<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
        attribute_compliance: AttributeComplianceAssessment,
    ) -> Result<AttributeComplianceResult, RegentError> {
        match attribute_compliance {
            AttributeComplianceAssessment::Compliant => Ok(AttributeComplianceResult::from(
                AttributeComplianceStatus::Compliant,
                None,
            )),
            AttributeComplianceAssessment::NonCompliant(remediations) => {
                if remediations.is_empty() {
                    return Err(RegentError::InternalLogicError(format!(
                        "This should not have been called as the ManagedHost is already compliant"
                    )));
                }

                let mut changes: Vec<(Remediation, InternalOperationOutcome)> = Vec::new();

                for remediation_ref in remediations.iter() {
                    let (remediation, internal_operation_outcome) = match remediation_ref {
                        Remediation::None(message) => {
                            return Err(RegentError::InternalLogicError(format!(
                                "Remediation::None({}) : get rid of this",
                                message
                            )));
                        }
                        Remediation::Ansible(_) => {
                            return Err(RegentError::InternalLogicError(String::from(
                                "an Ansible task is not applied on its own",
                            )));
                        }
                        Remediation::Runbook(_) => {
                            return Err(RegentError::InternalLogicError(String::from(
                                "a runbook runs through its host's Apply",
                            )));
                        }
                        Remediation::Pacman(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::Apt(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::AptRepo(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::YumDnf(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::DnfRepo(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::Dns(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::LineInFile(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Debug(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Ping(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Service(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Command(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::User(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Group(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Cron(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Hostname(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::Iptables(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::Ollama(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Onnx(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Template(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::Docker(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Podman(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Apptainer(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Enroot(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::NvidiaDriver(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::NvidiaContainerToolkit(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::AppleMps(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::Storage(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::FluentBit(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::NodeExporter(attribute_operation) => match attribute_operation
                            .call(transport, host_facts, optional_secret_provider)
                            .await
                        {
                            Ok(internal_operation_outcome) => {
                                (remediation_ref.clone(), internal_operation_outcome)
                            }
                            Err(details) => {
                                return Err(details);
                            }
                        },
                        Remediation::OtelCollector(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::Alloy(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::IisAppPool(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::IisSite(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                        Remediation::WindowsFeature(attribute_operation) => {
                            match attribute_operation
                                .call(transport, host_facts, optional_secret_provider)
                                .await
                            {
                                Ok(internal_operation_outcome) => {
                                    (remediation_ref.clone(), internal_operation_outcome)
                                }
                                Err(details) => {
                                    return Err(details);
                                }
                            }
                        }
                    };

                    changes.push((remediation, internal_operation_outcome.clone()));

                    if let InternalOperationOutcome::Failure(_detail) = &internal_operation_outcome
                    {
                        return Ok(AttributeComplianceResult::from(
                            AttributeComplianceStatus::Failed,
                            Some(changes),
                        ));
                    }
                }

                Ok(AttributeComplianceResult::from(
                    AttributeComplianceStatus::Remediated,
                    Some(changes),
                ))
            }
            AttributeComplianceAssessment::NonCompliantFatal(details) => {
                Ok(AttributeComplianceResult::from(
                    AttributeComplianceStatus::NonCompliantFatal(details),
                    None,
                ))
            }
        }
    }

    pub fn check(&self) -> Result<(), RegentError> {
        match self {
            AttributeDetail::Apt(desired_state_block) => desired_state_block.check(),
            AttributeDetail::AptRepo(desired_state_block) => desired_state_block.check(),
            AttributeDetail::YumDnf(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Dns(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Dhcp(desired_state_block) => desired_state_block.check(),
            AttributeDetail::DnfRepo(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Pacman(desired_state_block) => desired_state_block.check(),
            AttributeDetail::LineInFile(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Debug(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Ping(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Service(desired_state_block) => desired_state_block.check(),
            AttributeDetail::HttpCheck(desired_state_block) => desired_state_block.check(),
            AttributeDetail::TcpCheck(desired_state_block) => desired_state_block.check(),
            AttributeDetail::CommandCheck(desired_state_block) => desired_state_block.check(),
            AttributeDetail::ProbeCheck(desired_state_block) => desired_state_block.check(),
            AttributeDetail::User(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Group(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Cron(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Hostname(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Iptables(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Ollama(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Onnx(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Template(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Docker(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Podman(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Apptainer(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Enroot(desired_state_block) => desired_state_block.check(),
            AttributeDetail::NvidiaDriver(desired_state_block) => desired_state_block.check(),
            AttributeDetail::NvidiaContainerToolkit(desired_state_block) => {
                desired_state_block.check()
            }
            AttributeDetail::AppleMps(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Storage(desired_state_block) => desired_state_block.check(),
            AttributeDetail::FluentBit(desired_state_block) => desired_state_block.check(),
            AttributeDetail::NodeExporter(desired_state_block) => desired_state_block.check(),
            AttributeDetail::OtelCollector(desired_state_block) => desired_state_block.check(),
            AttributeDetail::Alloy(desired_state_block) => desired_state_block.check(),
            AttributeDetail::IisAppPool(desired_state_block) => desired_state_block.check(),
            AttributeDetail::IisSite(desired_state_block) => desired_state_block.check(),
            AttributeDetail::WindowsFeature(desired_state_block) => desired_state_block.check(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Remediation {
    None(String),
    Pacman(PacmanOperation),
    Apt(AptOperation),
    AptRepo(AptRepoOperation),
    YumDnf(YumDnfOperation),
    DnfRepo(DnfRepoOperation),
    Dns(DnsOperation),
    LineInFile(LineInFileOperation),
    Debug(DebugOperation),
    Ping(PingOperation),
    Service(ServiceOperation),
    Command(CommandOperation),
    User(UserOperation),
    Group(GroupOperation),
    Cron(CronOperation),
    Hostname(HostnameOperation),
    Iptables(IptablesOperation),
    Ollama(OllamaOperation),
    Onnx(OnnxOperation),
    Template(TemplateOperation),
    Docker(DockerOperation),
    Podman(PodmanOperation),
    Apptainer(ApptainerOperation),
    Enroot(EnrootOperation),
    NvidiaDriver(NvidiaDriverOperation),
    NvidiaContainerToolkit(NvidiaContainerToolkitOperation),
    AppleMps(AppleMpsOperation),
    Storage(StorageOperation),
    FluentBit(FluentBitOperation),
    NodeExporter(NodeExporterOperation),
    OtelCollector(OtelCollectorOperation),
    Alloy(AlloyOperation),
    IisAppPool(IisAppPoolOperation),
    IisSite(IisSiteOperation),
    WindowsFeature(WindowsFeatureOperation),
    /// An Ansible task (Ansible engine, see [`crate::engine::ansible`]): reported
    /// only, never applied on its own.
    Ansible(AnsibleTaskOperation),
    /// A runbook (`Remediate: !Runbook`), run by the host's Apply.
    Runbook(RunbookOperation),
}

impl std::fmt::Debug for Remediation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Remediation::None(details) => write!(f, "{}", details),
            Remediation::Pacman(operation) => write!(f, "{}", operation.display()),
            Remediation::Apt(operation) => write!(f, "{}", operation.display()),
            Remediation::AptRepo(operation) => write!(f, "{}", operation.display()),
            Remediation::YumDnf(operation) => write!(f, "{}", operation.display()),
            Remediation::Dns(operation) => write!(f, "{}", operation.display()),
            Remediation::DnfRepo(operation) => write!(f, "{}", operation.display()),
            Remediation::LineInFile(operation) => write!(f, "{}", operation.display()),
            Remediation::Debug(operation) => write!(f, "{}", operation.display()),
            Remediation::Ping(operation) => write!(f, "{}", operation.display()),
            Remediation::Service(operation) => write!(f, "{}", operation.display()),
            Remediation::Command(operation) => write!(f, "{}", operation.display()),
            Remediation::User(operation) => write!(f, "{}", operation.display()),
            Remediation::Group(operation) => write!(f, "{}", operation.display()),
            Remediation::Cron(operation) => write!(f, "{}", operation.display()),
            Remediation::Hostname(operation) => write!(f, "{}", operation.display()),
            Remediation::Iptables(operation) => write!(f, "{}", operation.display()),
            Remediation::Ollama(operation) => write!(f, "{}", operation.display()),
            Remediation::Onnx(operation) => write!(f, "{}", operation.display()),
            Remediation::Template(operation) => write!(f, "{}", operation.display()),
            Remediation::Docker(operation) => write!(f, "{}", operation.display()),
            Remediation::Podman(operation) => write!(f, "{}", operation.display()),
            Remediation::Apptainer(operation) => write!(f, "{}", operation.display()),
            Remediation::Enroot(operation) => write!(f, "{}", operation.display()),
            Remediation::NvidiaDriver(operation) => write!(f, "{}", operation.display()),
            Remediation::NvidiaContainerToolkit(operation) => write!(f, "{}", operation.display()),
            Remediation::AppleMps(operation) => write!(f, "{}", operation.display()),
            Remediation::Storage(operation) => write!(f, "{}", operation.display()),
            Remediation::FluentBit(operation) => write!(f, "{}", operation.display()),
            Remediation::NodeExporter(operation) => write!(f, "{}", operation.display()),
            Remediation::OtelCollector(operation) => write!(f, "{}", operation.display()),
            Remediation::Alloy(operation) => write!(f, "{}", operation.display()),
            Remediation::IisAppPool(operation) => write!(f, "{}", operation.display()),
            Remediation::IisSite(operation) => write!(f, "{}", operation.display()),
            Remediation::WindowsFeature(operation) => write!(f, "{}", operation.display()),
            Remediation::Ansible(operation) => write!(f, "{}", operation.display()),
            Remediation::Runbook(operation) => write!(f, "{}", operation.display()),
        }
    }
}

impl Remediation {
    pub async fn apply_desired_state<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        optional_secret_provider: &Option<SecretProvidersPool>,
        timeout_duration: Duration,
    ) -> Result<InternalOperationOutcome, RegentError> {
        match tokio_timeout(
            timeout_duration,
            self.raw_apply_desired_state(transport, host_facts, optional_secret_provider),
        )
        .await
        {
            Ok(raw_assesment_result) => raw_assesment_result,
            Err(_details) => {
                error!(timeout = ?timeout_duration, "Timeout elapsed");
                return Err(RegentError::TimeOutReached(format!(
                    "Timeout elapsed ({} ms) trying to run internal API call",
                    timeout_duration.as_millis()
                )));
            }
        }
    }

    pub async fn raw_apply_desired_state<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<InternalOperationOutcome, RegentError> {
        match self {
            Remediation::None(_) => {
                // This case should not occur here according to current logic
                Err(RegentError::InternalLogicError(String::from(
                    "Unexpected remediation",
                )))
            }
            Remediation::Pacman(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Apt(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::AptRepo(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::YumDnf(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::DnfRepo(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Dns(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::LineInFile(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Debug(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Ping(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Service(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Command(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::User(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Group(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Cron(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Hostname(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Iptables(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Ollama(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Onnx(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Template(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Docker(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Podman(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Apptainer(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Enroot(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::NvidiaDriver(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::NvidiaContainerToolkit(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::AppleMps(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Storage(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::FluentBit(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::NodeExporter(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::OtelCollector(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Alloy(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::IisAppPool(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::IisSite(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::WindowsFeature(operation) => {
                operation
                    .call(transport, host_facts, optional_secret_provider)
                    .await
            }
            Remediation::Ansible(_) => Err(RegentError::InternalLogicError(String::from(
                "an Ansible task is not applied on its own",
            ))),
            Remediation::Runbook(_) => Err(RegentError::InternalLogicError(String::from(
                "a runbook runs through its host's Apply",
            ))),
        }
    }

    pub fn display(&self) -> String {
        match self {
            Remediation::None(s) => format!("None({})", s),
            Remediation::Pacman(operation) => operation.display(),
            Remediation::Apt(operation) => operation.display(),
            Remediation::AptRepo(operation) => operation.display(),
            Remediation::YumDnf(operation) => operation.display(),
            Remediation::DnfRepo(operation) => operation.display(),
            Remediation::Dns(operation) => operation.display(),
            Remediation::LineInFile(operation) => operation.display(),
            Remediation::Debug(operation) => operation.display(),
            Remediation::Ping(operation) => operation.display(),
            Remediation::Service(operation) => operation.display(),
            Remediation::Command(operation) => operation.display(),
            Remediation::User(operation) => operation.display(),
            Remediation::Group(operation) => operation.display(),
            Remediation::Cron(operation) => operation.display(),
            Remediation::Hostname(operation) => operation.display(),
            Remediation::Iptables(operation) => operation.display(),
            Remediation::Ollama(operation) => operation.display(),
            Remediation::Onnx(operation) => operation.display(),
            Remediation::Template(operation) => operation.display(),
            Remediation::Docker(operation) => operation.display(),
            Remediation::Podman(operation) => operation.display(),
            Remediation::Apptainer(operation) => operation.display(),
            Remediation::Enroot(operation) => operation.display(),
            Remediation::NvidiaDriver(operation) => operation.display(),
            Remediation::NvidiaContainerToolkit(operation) => operation.display(),
            Remediation::AppleMps(operation) => operation.display(),
            Remediation::Storage(operation) => operation.display(),
            Remediation::FluentBit(operation) => operation.display(),
            Remediation::NodeExporter(operation) => operation.display(),
            Remediation::OtelCollector(operation) => operation.display(),
            Remediation::Alloy(operation) => operation.display(),
            Remediation::IisAppPool(operation) => operation.display(),
            Remediation::IisSite(operation) => operation.display(),
            Remediation::WindowsFeature(operation) => operation.display(),
            Remediation::Ansible(operation) => operation.display(),
            Remediation::Runbook(operation) => operation.display(),
        }
    }
}

// This type makes it impossible to have empty remediation lists elsewhere AKA error logic
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationsList {
    inner: Vec<Remediation>,
}

impl RemediationsList {
    pub fn from(remediations: Vec<Remediation>) -> Result<RemediationsList, RegentError> {
        if remediations.len() == 0 {
            Err(RegentError::InternalLogicError(format!(
                "Empty remediation list passed"
            )))
        } else {
            Ok(RemediationsList {
                inner: remediations,
            })
        }
    }

    pub fn remediations(&self) -> &Vec<Remediation> {
        &self.inner
    }

    pub fn into_inner(self) -> Vec<Remediation> {
        self.inner
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Remediation> {
        self.inner.iter()
    }
}

impl IntoIterator for RemediationsList {
    type Item = Remediation;
    type IntoIter = std::vec::IntoIter<Remediation>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

impl<'a> IntoIterator for &'a RemediationsList {
    type Item = &'a Remediation;
    type IntoIter = std::slice::Iter<'a, Remediation>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter()
    }
}

impl FromIterator<Remediation> for RemediationsList {
    fn from_iter<T: IntoIterator<Item = Remediation>>(iter: T) -> Self {
        RemediationsList {
            inner: Vec::from_iter(iter),
        }
    }
}

#[cfg(feature = "proto")]
#[path = "../../proto/conv/state__attribute.rs"]
mod proto_conv;
