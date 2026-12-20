//! `IisAppPool`: an IIS application pool (like DSC's `WebAppPool`,
//! Ansible's `win_iis_webapppool`). Feature `windows`.
//!
//! ```yaml
//! Attributes:
//!   - Name: myapp-pool
//!     Detail: !IisAppPool
//!       Name: MyAppPool
//!       State: Started              # Present | Started | Stopped | Absent
//!       AutoStart: true
//!       StartMode: AlwaysRunning    # OnDemand | AlwaysRunning
//!       ManagedRuntimeVersion: v4.0 # '' = no managed code
//!       ManagedPipelineMode: Integrated
//!       Identity: ApplicationPoolIdentity
//!       IdleTimeout: 0s             # 0s = never
//!       Recycling:
//!         PeriodicRestart: 0s       # 0s = off
//!         Schedule: ['03:00']
//!         PrivateMemoryKb: 2000000
//!       RecycleOn: [myapp config]
//!       Liveness:
//!         AnyOf:
//!           - !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200] }
//!           - !Http { Url: 'http://localhost/myapp/api/ping?db=stock', Status: [200] }
//!         Timeout: 10s
//!         OnFailure: Recycle        # Restart (stop, then start) | Recycle | !Runbook {..}
//!     Retries: 2
//!     Delay: 10s
//! ```
//!
//! Only the keys given are managed. `Present` creates the pool and leaves
//! its running state alone. `Liveness` probes a started, otherwise
//! compliant pool; `RecycleOn` / `RestartOn` recycle / restart it when one
//! of those earlier attributes was remediated in this Apply (like
//! `Service`'s `ReloadOn` / `RestartOn`).

use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use tracing::{info, warn};

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::{
    ApplyDesiredState, AssessCompliance, InternalOperationOutcome, RetryDelay, Timeout,
};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::probe::PROBE_MARGIN;
use crate::state::attribute::probe::liveness::{Liveness, OnFailure};
use crate::state::attribute::windows::{
    check_windows, iis_script, json_of, outcome, powershell, quote, timespan, windows_only,
};
use crate::state::attribute::{Become, Remediation, RemediationsList, Transport};
use crate::state::compliance::AttributeComplianceAssessment;

const WHAT: &str = "IisAppPool";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PoolState {
    /// Exists, running or not.
    Present,
    Started,
    Stopped,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StartMode {
    OnDemand,
    AlwaysRunning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PipelineMode {
    Integrated,
    Classic,
}

/// Built-in identities only: a specific account would need its password
/// on the host's command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PoolIdentity {
    ApplicationPoolIdentity,
    LocalSystem,
    LocalService,
    NetworkService,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Recycling {
    /// Recycle after this long (`0s` = never).
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub periodic_restart: Option<Duration>,
    /// Times of day (`HH:MM`) to recycle at; `[]` = none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Vec<String>>,
    /// Recycle above this private memory (KB; `0` = no limit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_memory_kb: Option<u64>,
    /// Recycle after this many requests (`0` = no limit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IisAppPoolDesiredState {
    pub name: String,
    pub state: PoolState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_start: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_mode: Option<StartMode>,
    /// `v4.0`, `v2.0`, or `''` (no managed code).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_runtime_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_pipeline_mode: Option<PipelineMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<PoolIdentity>,
    /// Stop idle worker processes after this long (`0s` = never).
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub idle_timeout: Option<Duration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycling: Option<Recycling>,
    /// Restart (stop, then start) when one of these earlier attributes (by
    /// `Name`) was remediated in this Apply.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restart_on: Vec<String>,
    /// Recycle when one of these earlier attributes (by `Name`) was
    /// remediated in this Apply (a restart wins when both apply).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recycle_on: Vec<String>,
    /// Probes the started pool must answer, and what to do otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liveness: Option<Liveness>,
}

impl IisAppPoolDesiredState {
    pub fn new(name: &str, state: PoolState) -> Self {
        Self {
            name: name.to_string(),
            state,
            auto_start: None,
            start_mode: None,
            managed_runtime_version: None,
            managed_pipeline_mode: None,
            identity: None,
            idle_timeout: None,
            recycling: None,
            restart_on: Vec::new(),
            recycle_on: Vec::new(),
            liveness: None,
        }
    }

    pub fn started(name: &str) -> Self {
        Self::new(name, PoolState::Started)
    }

    pub fn with_auto_start(mut self, auto_start: bool) -> Self {
        self.auto_start = Some(auto_start);
        self
    }

    pub fn with_start_mode(mut self, start_mode: StartMode) -> Self {
        self.start_mode = Some(start_mode);
        self
    }

    pub fn with_runtime(mut self, version: &str, mode: PipelineMode) -> Self {
        self.managed_runtime_version = Some(version.to_string());
        self.managed_pipeline_mode = Some(mode);
        self
    }

    pub fn with_identity(mut self, identity: PoolIdentity) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = Some(idle_timeout);
        self
    }

    pub fn with_recycling(mut self, recycling: Recycling) -> Self {
        self.recycling = Some(recycling);
        self
    }

    pub fn restart_on(mut self, attributes: &[&str]) -> Self {
        self.restart_on = attributes.iter().map(|a| a.to_string()).collect();
        self
    }

    pub fn recycle_on(mut self, attributes: &[&str]) -> Self {
        self.recycle_on = attributes.iter().map(|a| a.to_string()).collect();
        self
    }

    pub fn with_liveness(mut self, liveness: Liveness) -> Self {
        self.liveness = Some(liveness);
        self
    }

    pub fn subscriptions(&self) -> impl Iterator<Item = &String> {
        self.restart_on.iter().chain(&self.recycle_on)
    }

    /// The restart (or else recycle) due after `changed` attributes were
    /// remediated in this Apply, with the names behind it.
    pub fn triggered(
        &self,
        changed: &[String],
    ) -> Option<(IisAppPoolInternalOperation, Vec<String>)> {
        let by = |names: &Vec<String>| -> Vec<String> {
            names
                .iter()
                .filter(|n| changed.contains(n))
                .cloned()
                .collect()
        };
        let restart = by(&self.restart_on);
        if !restart.is_empty() {
            return Some((
                IisAppPoolInternalOperation::Restart(self.name.clone()),
                restart,
            ));
        }
        let recycle = by(&self.recycle_on);
        if !recycle.is_empty() {
            return Some((
                IisAppPoolInternalOperation::Recycle(self.name.clone()),
                recycle,
            ));
        }
        None
    }

    /// What brings the pool from `current` to this state (liveness aside).
    pub fn plan(&self, current: &PoolFacts) -> Vec<IisAppPoolInternalOperation> {
        use IisAppPoolInternalOperation as Op;
        let name = || self.name.clone();
        if self.state == PoolState::Absent {
            return match current.exists {
                true => vec![Op::Remove(name())],
                false => Vec::new(),
            };
        }
        let mut operations = Vec::new();
        if !current.exists {
            operations.push(Op::Create(name()));
        }
        let fresh = !current.exists;
        let mut set = |property: &str, desired: String, current: &str| {
            if fresh || !desired.eq_ignore_ascii_case(current) {
                operations.push(Op::Set {
                    pool: name(),
                    property: property.to_string(),
                    value: desired,
                });
            }
        };
        if let Some(auto_start) = self.auto_start {
            set(
                "autoStart",
                auto_start.to_string(),
                &current.auto_start.to_string(),
            );
        }
        if let Some(start_mode) = self.start_mode {
            set("startMode", format!("{start_mode:?}"), &current.start_mode);
        }
        if let Some(version) = &self.managed_runtime_version {
            set(
                "managedRuntimeVersion",
                version.clone(),
                &current.managed_runtime_version,
            );
        }
        if let Some(mode) = self.managed_pipeline_mode {
            set(
                "managedPipelineMode",
                format!("{mode:?}"),
                &current.managed_pipeline_mode,
            );
        }
        if let Some(identity) = self.identity {
            set(
                "processModel.identityType",
                format!("{identity:?}"),
                &current.identity_type,
            );
        }
        let mut seconds = |property: &str, desired: Duration, current: u64| {
            if fresh || desired.as_secs() != current {
                operations.push(Op::Set {
                    pool: name(),
                    property: property.to_string(),
                    value: timespan(desired),
                });
            }
        };
        if let Some(idle) = self.idle_timeout {
            seconds("processModel.idleTimeout", idle, current.idle_timeout_sec);
        }
        if let Some(recycling) = &self.recycling {
            if let Some(time) = recycling.periodic_restart {
                seconds(
                    "recycling.periodicRestart.time",
                    time,
                    current.periodic_restart_sec,
                );
            }
            let mut number = |property: &str, desired: u64, current: u64| {
                if fresh || desired != current {
                    operations.push(Op::Set {
                        pool: name(),
                        property: property.to_string(),
                        value: desired.to_string(),
                    });
                }
            };
            if let Some(memory) = recycling.private_memory_kb {
                number(
                    "recycling.periodicRestart.privateMemory",
                    memory,
                    current.private_memory_kb,
                );
            }
            if let Some(requests) = recycling.requests {
                number(
                    "recycling.periodicRestart.requests",
                    requests,
                    current.requests,
                );
            }
            if let Some(schedule) = &recycling.schedule {
                let mut desired: Vec<String> =
                    schedule.iter().filter_map(|t| time_of_day(t)).collect();
                desired.sort();
                desired.dedup();
                let mut now: Vec<String> = current
                    .schedule
                    .iter()
                    .filter_map(|t| time_of_day(t))
                    .collect();
                now.sort();
                if (fresh && !desired.is_empty()) || (!fresh && desired != now) {
                    operations.push(Op::SetSchedule {
                        pool: name(),
                        times: desired,
                    });
                }
            }
        }
        let started = current.state.eq_ignore_ascii_case("Started");
        match self.state {
            PoolState::Started if !started || fresh => operations.push(Op::Start(name())),
            PoolState::Stopped if started || fresh => operations.push(Op::Stop(name())),
            PoolState::Started | PoolState::Stopped | PoolState::Present | PoolState::Absent => {}
        }
        operations
    }

    fn read_script(&self) -> String {
        iis_script(&format!(
            r#"$n = {name}
if ($useModule) {{
  $p = Get-Item -LiteralPath ('IIS:\AppPools\' + $n) -ErrorAction SilentlyContinue
  if ($null -eq $p) {{ '{{"exists":false}}'; exit 0 }}
  $r = $p.recycling.periodicRestart
  $o = [ordered]@{{
    exists = $true
    state = [string](Get-WebAppPoolState -Name $n).Value
    autoStart = [bool]$p.autoStart
    startMode = [string]$p.startMode
    managedRuntimeVersion = [string]$p.managedRuntimeVersion
    managedPipelineMode = [string]$p.managedPipelineMode
    identityType = [string]$p.processModel.identityType
    idleTimeoutSec = [int64]$p.processModel.idleTimeout.TotalSeconds
    periodicRestartSec = [int64]$r.time.TotalSeconds
    privateMemoryKb = [int64]$r.privateMemory
    requests = [int64]$r.requests
    schedule = @($r.schedule.Collection | ForEach-Object {{ $_.value.ToString('hh\:mm\:ss') }})
  }}
}} else {{
  $x = Read-Appcmd list apppool "/apppool.name:$n" '/config:*' /xml
  $a = if ($null -ne $x) {{ $x.appcmd.APPPOOL }} else {{ $null }}
  if ($null -eq $a) {{ '{{"exists":false}}'; exit 0 }}
  $c = $a.add
  $r = $c.recycling.periodicRestart
  function Seconds($t) {{ if ([string]::IsNullOrEmpty($t)) {{ 0 }} else {{ [int64]([TimeSpan]::Parse($t).TotalSeconds) }} }}
  $o = [ordered]@{{
    exists = $true
    state = [string]$a.state
    autoStart = ([string]$c.autoStart -ne 'false')
    startMode = [string]$c.startMode
    managedRuntimeVersion = [string]$c.managedRuntimeVersion
    managedPipelineMode = [string]$c.managedPipelineMode
    identityType = [string]$c.processModel.identityType
    idleTimeoutSec = Seconds $c.processModel.idleTimeout
    periodicRestartSec = Seconds $r.time
    privateMemoryKb = [int64]$r.privateMemory
    requests = [int64]$r.requests
    schedule = @($r.schedule.add | ForEach-Object {{ [string]$_.value }})
  }}
}}
$o | ConvertTo-Json -Compress"#,
            name = quote(&self.name)
        ))
    }
}

/// `HH:MM` or `HH:MM:SS` as `HH:MM:SS`.
fn time_of_day(text: &str) -> Option<String> {
    let parts: Vec<&str> = text.trim().split(':').collect();
    let numbers: Option<Vec<u32>> = parts.iter().map(|p| p.parse().ok()).collect();
    match numbers?.as_slice() {
        [h, m] if *h < 24 && *m < 60 => Some(format!("{h:02}:{m:02}:00")),
        [h, m, s] if *h < 24 && *m < 60 && *s < 60 => Some(format!("{h:02}:{m:02}:{s:02}")),
        _ => None,
    }
}

/// What the host says of the pool.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PoolFacts {
    pub exists: bool,
    pub state: String,
    pub auto_start: bool,
    pub start_mode: String,
    pub managed_runtime_version: String,
    pub managed_pipeline_mode: String,
    pub identity_type: String,
    pub idle_timeout_sec: u64,
    pub periodic_restart_sec: u64,
    pub private_memory_kb: u64,
    pub requests: u64,
    #[serde(deserialize_with = "one_or_many")]
    pub schedule: Vec<String>,
}

/// Windows PowerShell 5.1 may write a one-item array as its item.
pub(crate) fn one_or_many<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<String>),
        One(String),
        Nothing(()),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::Many(many) => many,
        OneOrMany::One(one) => vec![one],
        OneOrMany::Nothing(()) => Vec::new(),
    })
}

impl Timeout for IisAppPoolDesiredState {
    fn default_timeout(&self) -> Duration {
        Duration::from_secs(60)
            + self
                .liveness
                .as_ref()
                .map(|l| l.longest_wait() + PROBE_MARGIN)
                .unwrap_or_default()
    }
}

impl RetryDelay for IisAppPoolDesiredState {}

impl Check for IisAppPoolDesiredState {
    fn check(&self) -> Result<(), RegentError> {
        let refuse = |why: &str| {
            Err(RegentError::IncoherentDesiredState(format!(
                "IIS application pool {}: {why}",
                self.name
            )))
        };
        if self.name.trim().is_empty() {
            return refuse("Name is empty");
        }
        if self.state != PoolState::Started
            && (!self.restart_on.is_empty() || !self.recycle_on.is_empty())
        {
            return refuse("RestartOn / RecycleOn need State: Started");
        }
        if let Some(version) = &self.managed_runtime_version
            && !["", "v2.0", "v4.0"].contains(&version.as_str())
        {
            return refuse("ManagedRuntimeVersion is v4.0, v2.0 or '' (no managed code)");
        }
        if let Some(schedule) = self.recycling.as_ref().and_then(|r| r.schedule.as_ref())
            && let Some(bad) = schedule.iter().find(|t| time_of_day(t).is_none())
        {
            return refuse(&format!(
                "Recycling Schedule: {bad} is not a time of day (HH:MM)"
            ));
        }
        if let Some(liveness) = &self.liveness {
            if self.state != PoolState::Started {
                return refuse("Liveness needs State: Started");
            }
            liveness.check()?;
        }
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        if let Some(liveness) = &self.liveness {
            liveness.check_host_compatibility(host_facts)?;
        }
        windows_only(host_facts, WHAT)
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for IisAppPoolDesiredState {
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
        let read = powershell(transport, &self.read_script()).await?;
        let current: PoolFacts = json_of(&read, &format!("reading pool {}", self.name))?;
        let mut remediations: Vec<Remediation> = self
            .plan(&current)
            .into_iter()
            .map(|operation| Remediation::IisAppPool(IisAppPoolOperation::new(operation)))
            .collect();
        if let (true, Some(liveness)) = (remediations.is_empty(), &self.liveness) {
            let outcome = liveness
                .probe(transport, host_facts, r#become, optional_secret_provider)
                .await?;
            if outcome.holds() {
                info!(target: "run", probes = outcome.summary(), "Liveness holds");
            } else {
                warn!(target: "run", probes = outcome.summary(), "Liveness failed");
                let name = self.name.clone();
                remediations.push(match liveness.on_failure() {
                    OnFailure::Recycle => Remediation::IisAppPool(IisAppPoolOperation::new(
                        IisAppPoolInternalOperation::Recycle(name),
                    )),
                    OnFailure::Restart => Remediation::IisAppPool(IisAppPoolOperation::new(
                        IisAppPoolInternalOperation::Restart(name),
                    )),
                    on_failure @ OnFailure::Runbook(_) => {
                        on_failure.runbook(outcome.summary()).ok_or_else(|| {
                            RegentError::InternalLogicError("runbook OnFailure".to_string())
                        })?
                    }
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
pub enum IisAppPoolInternalOperation {
    Create(String),
    Remove(String),
    Start(String),
    Stop(String),
    /// Graceful: a new worker process takes over before the old one stops.
    Recycle(String),
    /// Stop (waiting until stopped), then start.
    Restart(String),
    Set {
        pool: String,
        /// The configuration path, as for appcmd (`processModel.identityType`).
        property: String,
        value: String,
    },
    SetSchedule {
        pool: String,
        times: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IisAppPoolOperation {
    pub operation: IisAppPoolInternalOperation,
}

impl IisAppPoolOperation {
    pub fn new(operation: IisAppPoolInternalOperation) -> Self {
        Self { operation }
    }

    pub fn display(&self) -> String {
        use IisAppPoolInternalOperation as Op;
        match &self.operation {
            Op::Create(pool) => format!("Create IIS application pool {pool}"),
            Op::Remove(pool) => format!("Remove IIS application pool {pool}"),
            Op::Start(pool) => format!("Start IIS application pool {pool}"),
            Op::Stop(pool) => format!("Stop IIS application pool {pool}"),
            Op::Recycle(pool) => format!("Recycle IIS application pool {pool}"),
            Op::Restart(pool) => format!("Restart IIS application pool {pool}"),
            Op::Set {
                pool,
                property,
                value,
            } => format!("Set {property} = '{value}' on IIS application pool {pool}"),
            Op::SetSchedule { pool, times } => format!(
                "Set the recycling schedule of IIS application pool {pool} to [{}]",
                times.join(", ")
            ),
        }
    }

    /// The PowerShell script doing it (module, else appcmd).
    pub fn script(&self) -> String {
        use IisAppPoolInternalOperation as Op;
        let (pool, body) = match &self.operation {
            Op::Create(pool) => (
                pool,
                r#"if ($useModule) { New-WebAppPool -Name $n | Out-Null } else { Invoke-Appcmd add apppool "/name:$n" | Out-Null }"#
                    .to_string(),
            ),
            Op::Remove(pool) => (
                pool,
                r#"if ($useModule) { Remove-WebAppPool -Name $n } else { Invoke-Appcmd delete apppool "/apppool.name:$n" | Out-Null }"#
                    .to_string(),
            ),
            Op::Start(pool) => (pool, START.to_string()),
            Op::Stop(pool) => (pool, STOP.to_string()),
            Op::Recycle(pool) => (
                pool,
                r#"if ($useModule) { Restart-WebAppPool -Name $n } else { Invoke-Appcmd recycle apppool "/apppool.name:$n" | Out-Null }"#
                    .to_string(),
            ),
            Op::Restart(pool) => (pool, format!("{STOP}\n{START}")),
            Op::Set {
                pool,
                property,
                value,
            } => (
                pool,
                format!(
                    r#"$p = {property}
$v = {value}
if ($useModule) {{
  $typed = if ($v -eq 'true') {{ $true }} elseif ($v -eq 'false') {{ $false }} else {{ $v }}
  Set-ItemProperty -LiteralPath ('IIS:\AppPools\' + $n) -Name $p -Value $typed
}} else {{
  Invoke-Appcmd set apppool "/apppool.name:$n" "/${{p}}:$v" | Out-Null
}}"#,
                    property = quote(property),
                    value = quote(value)
                ),
            ),
            Op::SetSchedule { pool, times } => (
                pool,
                format!(
                    r#"$times = @({times})
if ($useModule) {{
  $path = 'IIS:\AppPools\' + $n
  Clear-ItemProperty -LiteralPath $path -Name recycling.periodicRestart.schedule
  foreach ($t in $times) {{ New-ItemProperty -LiteralPath $path -Name recycling.periodicRestart.schedule -Value @{{ value = $t }} | Out-Null }}
}} else {{
  Invoke-Appcmd set apppool "/apppool.name:$n" '/-recycling.periodicRestart.schedule' | Out-Null
  foreach ($t in $times) {{ Invoke-Appcmd set apppool "/apppool.name:$n" "/+recycling.periodicRestart.schedule.[value='$t']" | Out-Null }}
}}"#,
                    times = times.iter().map(|t| quote(t)).collect::<Vec<_>>().join(", ")
                ),
            ),
        };
        iis_script(&format!("$n = {}\n{body}", quote(pool)))
    }
}

const STOP: &str = r#"if ($useModule) {
  if ((Get-WebAppPoolState -Name $n).Value -ne 'Stopped') { Stop-WebAppPool -Name $n }
  $state = { (Get-WebAppPoolState -Name $n).Value }
} else {
  if ((& $appcmd list apppool "/apppool.name:$n" /text:state) -ne 'Stopped') { Invoke-Appcmd stop apppool "/apppool.name:$n" | Out-Null }
  $state = { & $appcmd list apppool "/apppool.name:$n" /text:state }
}
$deadline = (Get-Date).AddSeconds(30)
while ((& $state) -ne 'Stopped') {
  if ((Get-Date) -gt $deadline) { throw "application pool $n did not stop within 30 s" }
  Start-Sleep -Milliseconds 500
}"#;

const START: &str = r#"if ($useModule) {
  if ((Get-WebAppPoolState -Name $n).Value -ne 'Started') { Start-WebAppPool -Name $n }
} elseif ((& $appcmd list apppool "/apppool.name:$n" /text:state) -ne 'Started') {
  Invoke-Appcmd start apppool "/apppool.name:$n" | Out-Null
}"#;

impl Check for IisAppPoolOperation {
    fn check(&self) -> Result<(), RegentError> {
        Ok(())
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        windows_only(host_facts, WHAT)
    }
}

impl<Handler: Transport> ApplyDesiredState<Handler> for IisAppPoolOperation {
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
    use IisAppPoolInternalOperation as Op;

    fn running() -> PoolFacts {
        PoolFacts {
            exists: true,
            state: "Started".into(),
            auto_start: true,
            start_mode: "OnDemand".into(),
            managed_runtime_version: "v4.0".into(),
            managed_pipeline_mode: "Integrated".into(),
            identity_type: "ApplicationPoolIdentity".into(),
            idle_timeout_sec: 1200,
            periodic_restart_sec: 104_400,
            private_memory_kb: 0,
            requests: 0,
            schedule: Vec::new(),
        }
    }

    fn set(property: &str, value: &str) -> Op {
        Op::Set {
            pool: "MyAppPool".into(),
            property: property.into(),
            value: value.into(),
        }
    }

    #[test]
    fn yaml_form() {
        let pool: IisAppPoolDesiredState = yaml_serde::from_str(
            "Name: MyAppPool\nState: Started\nAutoStart: true\nStartMode: AlwaysRunning\nManagedRuntimeVersion: ''\nIdleTimeout: 0s\nRecycling: { PeriodicRestart: 0s, Schedule: ['03:00'] }\nRecycleOn: [config]\nLiveness:\n  AnyOf: [!Http { Url: 'http://localhost/ping', Status: [200] }]\n  OnFailure: Recycle\n",
        )
        .unwrap();
        assert_eq!(pool.state, PoolState::Started);
        assert_eq!(pool.managed_runtime_version.as_deref(), Some(""));
        assert_eq!(pool.idle_timeout, Some(Duration::ZERO));
        assert!(pool.check().is_ok());
        assert!(pool.default_timeout() > Duration::from_secs(60));
        let again: IisAppPoolDesiredState =
            yaml_serde::from_str(&yaml_serde::to_string(&pool).unwrap()).unwrap();
        assert_eq!(again, pool);
        assert!(
            yaml_serde::from_str::<IisAppPoolDesiredState>(
                "Name: x\nState: Started\nAutostart: true\n"
            )
            .is_err()
        );
    }

    #[test]
    fn checks() {
        assert!(IisAppPoolDesiredState::started(" ").check().is_err());
        assert!(
            IisAppPoolDesiredState::new("p", PoolState::Present)
                .recycle_on(&["config"])
                .check()
                .is_err()
        );
        assert!(
            IisAppPoolDesiredState::started("p")
                .with_runtime("v3.5", PipelineMode::Integrated)
                .check()
                .is_err()
        );
        let schedule = |times: &[&str]| {
            IisAppPoolDesiredState::started("p").with_recycling(Recycling {
                schedule: Some(times.iter().map(|t| t.to_string()).collect()),
                ..Recycling::default()
            })
        };
        assert!(schedule(&["03:00", "23:30:15"]).check().is_ok());
        assert!(schedule(&["25:00"]).check().is_err());
    }

    #[test]
    fn plans() {
        let desired = IisAppPoolDesiredState::started("MyAppPool")
            .with_start_mode(StartMode::AlwaysRunning)
            .with_identity(PoolIdentity::ApplicationPoolIdentity)
            .with_idle_timeout(Duration::ZERO)
            .with_recycling(Recycling {
                periodic_restart: Some(Duration::from_secs(104_400)),
                schedule: Some(vec!["3:00".into()]),
                ..Recycling::default()
            });
        assert_eq!(
            desired.plan(&running()),
            vec![
                set("startMode", "AlwaysRunning"),
                set("processModel.idleTimeout", "00:00:00"),
                Op::SetSchedule {
                    pool: "MyAppPool".into(),
                    times: vec!["03:00:00".into()]
                },
            ]
        );
        let done = PoolFacts {
            start_mode: "AlwaysRunning".into(),
            idle_timeout_sec: 0,
            schedule: vec!["03:00:00".into()],
            ..running()
        };
        assert!(desired.plan(&done).is_empty());
        let stopped = PoolFacts {
            state: "Stopped".into(),
            ..done.clone()
        };
        assert_eq!(desired.plan(&stopped), vec![Op::Start("MyAppPool".into())]);
        assert!(
            IisAppPoolDesiredState::new("MyAppPool", PoolState::Present)
                .plan(&stopped)
                .is_empty()
        );
        assert_eq!(
            IisAppPoolDesiredState::new("MyAppPool", PoolState::Absent).plan(&stopped),
            vec![Op::Remove("MyAppPool".into())]
        );
        assert!(
            IisAppPoolDesiredState::new("MyAppPool", PoolState::Absent)
                .plan(&PoolFacts::default())
                .is_empty()
        );
        assert_eq!(
            IisAppPoolDesiredState::started("MyAppPool")
                .with_auto_start(true)
                .plan(&PoolFacts::default()),
            vec![
                Op::Create("MyAppPool".into()),
                set("autoStart", "true"),
                Op::Start("MyAppPool".into())
            ]
        );
    }

    #[test]
    fn facts_from_both_readers() {
        let module: PoolFacts = serde_json::from_str(
            r#"{"exists":true,"state":"Started","autoStart":true,"startMode":"OnDemand","managedRuntimeVersion":"v4.0","managedPipelineMode":"Integrated","identityType":"ApplicationPoolIdentity","idleTimeoutSec":1200,"periodicRestartSec":104400,"privateMemoryKb":0,"requests":0,"schedule":"03:00:00"}"#,
        )
        .unwrap();
        assert_eq!(module.schedule, vec!["03:00:00".to_string()]);
        let absent: PoolFacts = serde_json::from_str(r#"{"exists":false}"#).unwrap();
        assert!(!absent.exists);
        let empty: PoolFacts = serde_json::from_str(r#"{"exists":true,"schedule":null}"#).unwrap();
        assert!(empty.schedule.is_empty());
    }

    #[test]
    fn triggers() {
        let pool = IisAppPoolDesiredState::started("p")
            .recycle_on(&["config"])
            .restart_on(&["binaries"]);
        assert_eq!(
            pool.triggered(&["config".into()]),
            Some((Op::Recycle("p".into()), vec!["config".to_string()]))
        );
        assert_eq!(
            pool.triggered(&["config".into(), "binaries".into()]),
            Some((Op::Restart("p".into()), vec!["binaries".to_string()]))
        );
        assert_eq!(pool.triggered(&["other".into()]), None);
        assert_eq!(pool.subscriptions().count(), 2);
    }

    #[test]
    fn scripts_quote_their_values() {
        let script = IisAppPoolOperation::new(Op::Set {
            pool: "it's".into(),
            property: "managedRuntimeVersion".into(),
            value: "".into(),
        })
        .script();
        assert!(script.contains("$n = 'it''s'"));
        assert!(script.contains("$v = ''"));
        assert!(script.contains("Set-ItemProperty"));
        assert!(script.contains("Invoke-Appcmd set apppool"));
        let restart = IisAppPoolOperation::new(Op::Restart("p".into())).script();
        assert!(restart.find("Stop-WebAppPool") < restart.find("Start-WebAppPool"));
        let schedule = IisAppPoolOperation::new(Op::SetSchedule {
            pool: "p".into(),
            times: vec!["03:00:00".into(), "15:00:00".into()],
        })
        .script();
        assert!(schedule.contains("$times = @('03:00:00', '15:00:00')"));
    }
}

#[cfg(feature = "proto")]
#[path = "../../../proto/conv/state__attribute__windows__iis_app_pool.rs"]
mod proto_conv;
