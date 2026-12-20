//! Automation engines
//!
//! A [`RegentTask`](crate::RegentTask) checks or applies a desired state on one
//! host with one **automation engine**:
//!
//! | Engine | [`EngineKind`] | Desired state | Cargo feature |
//! |---|---|---|---|
//! | regent-sdk's own attributes, displayed as "Regent" | [`EngineKind::Embedded`] | [`DesiredState`] | `embedded` (default) |
//! | Ansible (`ansible-playbook` run from the controller) | [`EngineKind::Ansible`] | [`AnsibleState`] | `ansible` |
//!
//! A feature lets the SDK **run** its engine; every engine's **types** are always
//! compiled, so any program can build, send, store and decode the tasks and
//! reports of every engine (e.g. a scheduler building Ansible tasks it never runs).
//! Running a task whose engine is not compiled in gives a report with
//! [`RegentError::EngineUnavailable`].
//!
//! Every engine reports through the same types: [`RegentTaskReport`](crate::task::RegentTaskReport)
//! (with the [`EngineInfo`] of the engine that ran), [`ManagedHostStatus`],
//! [`Change`](crate::state::compliance::Change) and the live view's
//! [`LiveEvent`](crate::LiveEvent)s.
//!
//! The common part of a run is done by the task, the same for every engine:
//! build the host, connect to it through the SDK's transport, take the host lock
//! ([`crate::hosts::lock`]) for the whole run, honour cancellation. The engine
//! then does the rest ([`AutomationEngine::run`]).
//!
//! # YAML form of [`EngineState`]
//!
//! Externally tagged, like the rest of the SDK. A plain [`DesiredState`] (no tag)
//! reads as [`EngineState::Embedded`], so existing desired-state files keep working:
//!
//! ```yaml
//! # embedded (also accepted with an `!Embedded` tag)
//! Attributes:
//!   - Name: nginx
//!     Detail: !Apt
//!       Package: nginx
//!       State: !Present
//! ```
//!
//! ```yaml
//! !Ansible
//! Source:
//!   Repo: https://git.example.com/ops/ansible.git
//!   Revision: 3f2a9c1e5b7d4e8a9c217d4e5f6a8b90c1d2e3f4
//!   Path: ansible
//! Stack:
//!   - Role: baseline
//!     Vars: { ntp_servers: [ntp1.example.com] }
//!   - Role: nginx
//!     Vars: { nginx_port: 8080 }
//! ```

pub mod ansible;
#[cfg(feature = "embedded")]
mod embedded;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::hosts::lock::HostLock;
use crate::hosts::managed_host::{ManagedHost, ManagedHostBuilder};
use crate::state::DesiredState;
use crate::state::compliance::ManagedHostStatus;
use crate::task::{CancellationToken, Mode};

use ansible::{AnsibleModuleCall, AnsibleSettings, AnsibleState};

/// The automation engines the SDK knows.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EngineKind {
    /// regent-sdk's own attributes (display name "Regent").
    Embedded,
    Ansible,
}

impl EngineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineKind::Embedded => "embedded",
            EngineKind::Ansible => "ansible",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            EngineKind::Embedded => "Regent",
            EngineKind::Ansible => "Ansible",
        }
    }

    pub fn is_compiled_in(&self) -> bool {
        match self {
            EngineKind::Embedded => cfg!(feature = "embedded"),
            EngineKind::Ansible => cfg!(all(feature = "ansible", unix)),
        }
    }
}

impl std::fmt::Display for EngineKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a task checks or applies on a host, for one engine.
#[derive(Serialize, Clone, Debug)]
pub enum EngineState {
    Embedded(DesiredState),
    Ansible(AnsibleState),
    /// One Ansible module call (ad hoc, no repository).
    AnsibleModule(AnsibleModuleCall),
}

impl EngineState {
    pub fn kind(&self) -> EngineKind {
        match self {
            EngineState::Embedded(_) => EngineKind::Embedded,
            EngineState::Ansible(_) | EngineState::AnsibleModule(_) => EngineKind::Ansible,
        }
    }

    pub fn as_embedded(&self) -> Option<&DesiredState> {
        match self {
            EngineState::Embedded(state) => Some(state),
            EngineState::Ansible(_) | EngineState::AnsibleModule(_) => None,
        }
    }

    pub fn as_ansible(&self) -> Option<&AnsibleState> {
        match self {
            EngineState::Ansible(state) => Some(state),
            EngineState::Embedded(_) | EngineState::AnsibleModule(_) => None,
        }
    }
}

impl From<DesiredState> for EngineState {
    fn from(state: DesiredState) -> Self {
        EngineState::Embedded(state)
    }
}

impl From<AnsibleState> for EngineState {
    fn from(state: AnsibleState) -> Self {
        EngineState::Ansible(state)
    }
}

impl From<AnsibleModuleCall> for EngineState {
    fn from(call: AnsibleModuleCall) -> Self {
        EngineState::AnsibleModule(call)
    }
}

// Externally tagged (`{"Ansible": {..}}`, `!Ansible`), plus a plain
// `DesiredState` (`{"Attributes": [..]}`) read as `Embedded`.
impl<'de> Deserialize<'de> for EngineState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{self, EnumAccess, MapAccess, VariantAccess};

        const VARIANTS: &[&str] = &["Embedded", "Ansible", "AnsibleModule"];

        #[derive(Deserialize)]
        enum Tag {
            Embedded,
            Ansible,
            AnsibleModule,
        }

        struct StateVisitor;

        impl<'de> de::Visitor<'de> for StateVisitor {
            type Value = EngineState;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(
                    "an engine state (`Embedded`, `Ansible`, `AnsibleModule`) or a desired state",
                )
            }

            fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<EngineState, A::Error> {
                let (tag, variant) = data.variant::<Tag>()?;
                Ok(match tag {
                    Tag::Embedded => EngineState::Embedded(variant.newtype_variant()?),
                    Tag::Ansible => EngineState::Ansible(variant.newtype_variant()?),
                    Tag::AnsibleModule => EngineState::AnsibleModule(variant.newtype_variant()?),
                })
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<EngineState, A::Error> {
                let Some(key) = map.next_key::<String>()? else {
                    return Err(de::Error::invalid_length(0, &self));
                };
                let state = match key.as_str() {
                    "Embedded" => EngineState::Embedded(map.next_value()?),
                    "Ansible" => EngineState::Ansible(map.next_value()?),
                    "AnsibleModule" => EngineState::AnsibleModule(map.next_value()?),
                    "Attributes" => EngineState::Embedded(DesiredState {
                        attributes: map.next_value()?,
                    }),
                    other => {
                        return Err(de::Error::unknown_variant(other, VARIANTS));
                    }
                };
                if let Some(extra) = map.next_key::<String>()? {
                    return Err(de::Error::unknown_field(&extra, &[]));
                }
                Ok(state)
            }
        }

        deserializer.deserialize_any(StateVisitor)
    }
}

/// Which engine ran a task, and its version (e.g. `ansible-core 2.19.2`; the SDK's
/// version for the embedded engine).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EngineInfo {
    pub kind: EngineKind,
    pub version: String,
}

impl EngineInfo {
    pub fn embedded() -> Self {
        Self {
            kind: EngineKind::Embedded,
            version: crate::VERSION.to_string(),
        }
    }
}

/// Status of one step of a run (an Ansible task), in the live view
/// ([`LiveEvent::StepFinished`](crate::LiveEvent::StepFinished)) and in
/// [`AnsibleTaskOperation`](ansible::AnsibleTaskOperation).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StepStatus {
    Ok,
    Changed,
    WouldChange,
    Failed,
    /// Failed, but the step allows it (Ansible's `ignore_errors`).
    FailedIgnored,
    /// Skipped by a condition.
    Skipped,
    /// Not checked: the assessment cannot run it without changing the host
    /// (e.g. Ansible's check mode skips `command` / `shell` tasks).
    SkippedInCheck,
    Unreachable,
}

impl StepStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            StepStatus::Ok => "ok",
            StepStatus::Changed => "changed",
            StepStatus::WouldChange => "would_change",
            StepStatus::Failed => "failed",
            StepStatus::FailedIgnored => "failed_ignored",
            StepStatus::Skipped => "skipped",
            StepStatus::SkippedInCheck => "skipped_in_check",
            StepStatus::Unreachable => "unreachable",
        }
    }
}

/// Settings of the engines on the machine running tasks (a runner, an agent):
/// not part of a task, see [`RegentTask::set_engine_settings`](crate::RegentTask::set_engine_settings).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct EngineSettings {
    #[serde(default)]
    pub ansible: AnsibleSettings,
}

/// An automation engine. Engines are a closed set (the SDK is their home):
/// [`RegentTask`](crate::RegentTask) dispatches on [`EngineState`]; implementing
/// this trait outside the SDK has no use.
#[allow(async_fn_in_trait)]
pub trait AutomationEngine {
    const KIND: EngineKind;
    type State;

    /// Checks the engine can run here (program present, supported version).
    /// Errors are [`RegentError::EngineUnavailable`].
    async fn check_available(settings: &EngineSettings) -> Result<EngineInfo, RegentError>;

    /// Assess (read-only) or apply `state` on the connected, locked host.
    async fn run(
        ctx: &mut RunContext<'_>,
        state: &Self::State,
        mode: Mode,
    ) -> Result<ManagedHostStatus, RegentError>;
}

/// What an engine gets for one run: the host, connected, with the host lock held
/// for the whole run.
pub struct RunContext<'a> {
    pub(crate) host: &'a mut ManagedHost,
    // Read by the Ansible engine only
    #[allow(dead_code)]
    pub(crate) builder: &'a ManagedHostBuilder,
    #[allow(dead_code)]
    pub(crate) lock: &'a mut HostLock,
    #[allow(dead_code)]
    pub(crate) settings: &'a EngineSettings,
    pub(crate) cancel: &'a CancellationToken,
    pub(crate) run_id: &'a str,
}

impl RunContext<'_> {
    pub fn host_id(&self) -> &str {
        self.host.id()
    }

    /// The run's id (the task's idempotency key).
    pub fn run_id(&self) -> &str {
        self.run_id
    }

    pub fn cancel(&self) -> &CancellationToken {
        self.cancel
    }
}

pub(crate) async fn check_available(
    kind: EngineKind,
    #[allow(unused_variables)] settings: &EngineSettings,
) -> Result<EngineInfo, RegentError> {
    match kind {
        #[cfg(feature = "embedded")]
        EngineKind::Embedded => embedded::Embedded::check_available(settings).await,
        #[cfg(all(feature = "ansible", unix))]
        EngineKind::Ansible => ansible::Ansible::check_available(settings).await,
        #[allow(unreachable_patterns)]
        other => Err(not_compiled_in(other)),
    }
}

pub(crate) async fn run(
    ctx: &mut RunContext<'_>,
    state: &EngineState,
    mode: Mode,
) -> Result<ManagedHostStatus, RegentError> {
    match state {
        #[cfg(feature = "embedded")]
        EngineState::Embedded(state) => embedded::Embedded::run(ctx, state, mode).await,
        #[cfg(all(feature = "ansible", unix))]
        EngineState::Ansible(state) => ansible::Ansible::run(ctx, state, mode).await,
        #[cfg(all(feature = "ansible", unix))]
        EngineState::AnsibleModule(call) => ansible::Ansible::run_module(ctx, call, mode).await,
        #[allow(unreachable_patterns)]
        other => {
            let _ = (ctx, mode);
            Err(not_compiled_in(other.kind()))
        }
    }
}

fn not_compiled_in(kind: EngineKind) -> RegentError {
    RegentError::EngineUnavailable(format!(
        "{kind}: this regent-sdk build does not include the `{kind}` feature"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSIBLE_YAML: &str = r#"
!Ansible
Source:
  Repo: https://git.example.com/ops/ansible.git
  Revision: 3f2a9c1e5b7d4e8a9c217d4e5f6a8b90c1d2e3f4
  Path: ansible
  Credentials: { SecRef: /etc/regency/secrets/git-token, Provider: files }
Stack:
  - Role: baseline
    Vars: { ntp_servers: [ntp1.example.com] }
  - Role: nginx
    Vars: { nginx_port: 8080 }
"#;

    #[test]
    fn plain_desired_state_reads_as_embedded() {
        let state: EngineState = yaml_serde::from_str("Attributes: []").unwrap();
        assert_eq!(state.kind(), EngineKind::Embedded);
        let state: EngineState = serde_json::from_str(r#"{"Attributes": []}"#).unwrap();
        assert_eq!(state.kind(), EngineKind::Embedded);
    }

    #[test]
    fn tagged_states_read_in_yaml_and_json() {
        let state: EngineState = yaml_serde::from_str("!Embedded\nAttributes: []").unwrap();
        assert_eq!(state.kind(), EngineKind::Embedded);

        let state: EngineState = yaml_serde::from_str(ANSIBLE_YAML).unwrap();
        let ansible = state.as_ansible().unwrap();
        assert_eq!(ansible.stack.len(), 2);
        assert_eq!(ansible.source.path.as_deref(), Some("ansible"));

        let json = serde_json::to_string(&state).unwrap();
        assert!(json.starts_with(r#"{"Ansible":"#));
        let back: EngineState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.kind(), EngineKind::Ansible);
    }

    #[test]
    fn unknown_engines_and_extra_keys_are_refused() {
        let state: EngineState =
            yaml_serde::from_str("!AnsibleModule\nModule: ansible.builtin.ping\n").unwrap();
        assert_eq!(state.kind(), EngineKind::Ansible);
        assert!(state.as_ansible().is_none());
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(
            json,
            r#"{"AnsibleModule":{"Module":"ansible.builtin.ping"}}"#
        );
        assert!(matches!(
            serde_json::from_str::<EngineState>(&json).unwrap(),
            EngineState::AnsibleModule(_)
        ));
        assert!(serde_json::from_str::<EngineState>(r#"{"Puppet": {}}"#).is_err());
        assert!(serde_json::from_str::<EngineState>(r#"{"Attributes": [], "Extra": 1}"#).is_err());
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/engine.rs"]
mod proto_conv;
