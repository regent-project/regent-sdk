//! Actions: side effects in a desired state, next to its attributes.
//!
//! An [`Attribute`] has a check: it is assessed, it is idempotent, and its
//! outcome makes the host's compliance. An [`Action`] has none: it reacts to
//! changes (reload, restart, cache flush) and its outcome never changes the
//! compliance, though it is always reported ([`ActionReport`]).
//!
//! In YAML both sit in the one ordered list under `Attributes:`; an entry
//! with `Detail:` is an attribute, an entry with `Action:` an action:
//!
//! ```yaml
//! Attributes:
//!   - Name: nginx config
//!     Become: !Sudo
//!     Detail: !LineInFile
//!       FilePath: /etc/nginx/nginx.conf
//!       Line: !Raw "worker_processes 4;"
//!       State: !Present { Create: false }
//!   - Name: reload nginx
//!     Become: !Sudo
//!     Action: !Service
//!       Name: nginx
//!       Do: Reload
//!     OnChange: [nginx config]   # omitted: any earlier attribute
//! ```
//!
//! Triggers: `OnChange` (the default) runs the action during an Apply when
//! one of the named earlier attributes (any earlier attribute when it is
//! omitted) was remediated in this run; `Always: true` runs it at every
//! Apply. An Assess runs no action ("would run"), except `Always` actions
//! with `RunOnAssess: true`.

use std::time::Duration;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tera::Context;

use crate::error::RegentError;
use crate::hosts::managed_host::InternalOperationOutcome;
use crate::hosts::privilege::Become;
use crate::state::attribute::shell::command::{CommandDesiredState, CommandOperation};
use crate::state::attribute::system::service::{ServiceInternalOperation, ServiceOperation};
use crate::state::attribute::{Attribute, AttributeDetail, Remediation};

const DEFAULT_ACTION_TIMEOUT: Duration = Duration::from_secs(60);

/// What an action does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ActionDetail {
    /// Run a command (`Cmd`, clear text or a secret reference).
    Command(CommandDesiredState),
    /// Reload or restart a service (systemd, OpenRC, launchd…).
    Service(ServiceAction),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceAction {
    pub name: String,
    pub r#do: ServiceDo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ServiceDo {
    Reload,
    Restart,
}

/// When an action runs during an Apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// After a change of one of these earlier attributes (by `Name`); empty:
    /// of any earlier attribute.
    OnChange(Vec<String>),
    Always,
}

fn become_none() -> Become {
    Become::None
}

fn is_none_become(r#become: &Become) -> bool {
    *r#become == Become::None
}

/// A side effect of a desired state (see the [module](self) documentation).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Action {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default = "become_none", skip_serializing_if = "is_none_become")]
    pub r#become: Become,
    action: ActionDetail,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on_change: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    always: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    run_on_assess: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ignore_errors: bool,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    timeout: Option<Duration>,
}

impl Action {
    /// An action triggered by a change of any earlier attribute.
    pub fn new(detail: ActionDetail, r#become: Become, name: Option<String>) -> Self {
        Self {
            name,
            r#become,
            action: detail,
            on_change: None,
            always: false,
            run_on_assess: false,
            ignore_errors: false,
            timeout: None,
        }
    }

    pub fn command(cmd: CommandDesiredState, r#become: Become, name: Option<String>) -> Self {
        Self::new(ActionDetail::Command(cmd), r#become, name)
    }

    pub fn service(service: &str, r#do: ServiceDo, r#become: Become, name: Option<String>) -> Self {
        Self::new(
            ActionDetail::Service(ServiceAction {
                name: service.to_string(),
                r#do,
            }),
            r#become,
            name,
        )
    }

    pub fn on_change(mut self, attributes: &[&str]) -> Self {
        self.on_change = Some(attributes.iter().map(|a| a.to_string()).collect());
        self.always = false;
        self
    }

    pub fn always(mut self) -> Self {
        self.always = true;
        self.on_change = None;
        self
    }

    /// Run an `Always` action during an Assess too.
    pub fn run_on_assess(mut self, run: bool) -> Self {
        self.run_on_assess = run;
        self
    }

    /// A failure stays in the report but does not mark the run.
    pub fn ignore_errors(mut self, ignore: bool) -> Self {
        self.ignore_errors = ignore;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn detail(&self) -> &ActionDetail {
        &self.action
    }

    pub fn trigger(&self) -> Trigger {
        if self.always {
            Trigger::Always
        } else {
            Trigger::OnChange(self.on_change.clone().unwrap_or_default())
        }
    }

    pub fn runs_on_assess(&self) -> bool {
        self.always && self.run_on_assess
    }

    pub fn ignores_errors(&self) -> bool {
        self.ignore_errors
    }

    pub fn timeout(&self) -> Duration {
        self.timeout.unwrap_or(DEFAULT_ACTION_TIMEOUT)
    }

    pub fn name(&self) -> String {
        match (&self.name, &self.action) {
            (Some(name), _) => name.clone(),
            (None, ActionDetail::Command(_)) => "Command".to_string(),
            (None, ActionDetail::Service(service)) => {
                format!("{:?} {}", service.r#do, service.name)
            }
        }
    }

    /// What it runs, as the operation remediations use.
    pub fn operation(&self) -> Remediation {
        match &self.action {
            ActionDetail::Command(command) => Remediation::Command(CommandOperation::new(
                command.cmd().clone(),
                self.r#become.clone(),
            )),
            ActionDetail::Service(service) => {
                let name = service.name.clone();
                Remediation::Service(ServiceOperation::new(
                    match service.r#do {
                        ServiceDo::Reload => ServiceInternalOperation::Reload(name),
                        ServiceDo::Restart => ServiceInternalOperation::Restart(name),
                    },
                    self.r#become.clone(),
                ))
            }
        }
    }

    pub fn check(&self) -> Result<(), RegentError> {
        if self.always && self.on_change.is_some() {
            return Err(RegentError::IncoherentDesiredState(format!(
                "action {}: Always and OnChange exclude each other",
                self.name()
            )));
        }
        if self.run_on_assess && !self.always {
            return Err(RegentError::IncoherentDesiredState(format!(
                "action {}: RunOnAssess needs Always (OnChange never fires in an Assess)",
                self.name()
            )));
        }
        if let ActionDetail::Service(service) = &self.action
            && service.name.trim().is_empty()
        {
            return Err(RegentError::IncoherentDesiredState(format!(
                "action {}: Service needs a Name",
                self.name()
            )));
        }
        Ok(())
    }

    /// The action with the host's variables rendered (Tera), as attributes do.
    pub fn consider_context(&self, context: &Context) -> Result<Action, RegentError> {
        let serialized = serde_json::to_string(self)
            .map_err(|e| RegentError::InternalLogicError(e.to_string()))?;
        let rendered = tera::Tera::one_off(&serialized, context, true).map_err(|e| {
            RegentError::FailureToConsiderContext(format!(
                "Failed to consider dynamic context : {e}"
            ))
        })?;
        let action: Action = serde_json::from_str(&rendered)
            .map_err(|e| RegentError::FailureToConsiderContext(e.to_string()))?;
        action.check().map_err(|e| {
            RegentError::FailureToConsiderContext(format!("Post-template validation failed: {e}"))
        })?;
        Ok(action)
    }
}

/// One entry of a desired state: an attribute or an action.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Step {
    Attribute(Attribute),
    Action(Action),
}

impl Step {
    pub fn name(&self) -> String {
        match self {
            Step::Attribute(attribute) => attribute.name(),
            Step::Action(action) => action.name(),
        }
    }

    pub fn as_attribute(&self) -> Option<&Attribute> {
        match self {
            Step::Attribute(attribute) => Some(attribute),
            Step::Action(_) => None,
        }
    }

    pub fn as_action(&self) -> Option<&Action> {
        match self {
            Step::Attribute(_) => None,
            Step::Action(action) => Some(action),
        }
    }
}

impl From<Attribute> for Step {
    fn from(attribute: Attribute) -> Self {
        Step::Attribute(attribute)
    }
}

impl From<Action> for Step {
    fn from(action: Action) -> Self {
        Step::Action(action)
    }
}

impl Serialize for Step {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Step::Attribute(attribute) => attribute.serialize(serializer),
            Step::Action(action) => action.serialize(serializer),
        }
    }
}

const COMMAND_IS_AN_ACTION: &str = "`Command` is now an action: use `Action: !Command` \
     (with `OnChange` or `Always`), or the `Exec` attribute";

/// Read field by field (YAML tags such as `!Sudo` cannot go through serde's
/// buffered untagged enums), then decide by `Detail` / `Action`.
impl<'de> Deserialize<'de> for Step {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StepVisitor;

        impl<'de> Visitor<'de> for StepVisitor {
            type Value = Step;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an attribute (with Detail) or an action (with Action)")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Step, A::Error> {
                let mut name: Option<Option<String>> = None;
                let mut r#become: Option<Become> = None;
                let mut detail: Option<AttributeDetail> = None;
                let mut action: Option<ActionDetail> = None;
                let mut timeout: Option<Option<Duration>> = None;
                let mut on_change: Option<Vec<String>> = None;
                let mut always: Option<bool> = None;
                let mut run_on_assess: Option<bool> = None;
                let mut ignore_errors: Option<bool> = None;
                fn once<T, E: de::Error>(
                    slot: &mut Option<T>,
                    key: &'static str,
                    value: T,
                ) -> Result<(), E> {
                    if slot.replace(value).is_some() {
                        return Err(E::duplicate_field(key));
                    }
                    Ok(())
                }
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "Name" => once(&mut name, "Name", map.next_value()?)?,
                        "Become" => once(&mut r#become, "Become", map.next_value()?)?,
                        "Detail" => {
                            let value = map.next_value::<AttributeDetail>().map_err(|e| {
                                let text = e.to_string();
                                if text.contains("unknown variant `Command`") {
                                    de::Error::custom(COMMAND_IS_AN_ACTION)
                                } else {
                                    de::Error::custom(text)
                                }
                            })?;
                            once(&mut detail, "Detail", value)?
                        }
                        "Action" => once(&mut action, "Action", map.next_value()?)?,
                        "Timeout" => once(
                            &mut timeout,
                            "Timeout",
                            map.next_value::<humantime_serde::Serde<Option<Duration>>>()?
                                .into_inner(),
                        )?,
                        "OnChange" => once(&mut on_change, "OnChange", map.next_value()?)?,
                        "Always" => once(&mut always, "Always", map.next_value()?)?,
                        "RunOnAssess" => {
                            once(&mut run_on_assess, "RunOnAssess", map.next_value()?)?
                        }
                        "IgnoreErrors" => {
                            once(&mut ignore_errors, "IgnoreErrors", map.next_value()?)?
                        }
                        other => {
                            return Err(de::Error::unknown_field(
                                other,
                                &[
                                    "Name",
                                    "Become",
                                    "Detail",
                                    "Action",
                                    "Timeout",
                                    "OnChange",
                                    "Always",
                                    "RunOnAssess",
                                    "IgnoreErrors",
                                ],
                            ));
                        }
                    }
                }
                match (detail, action) {
                    (Some(detail), None) => {
                        for (given, key) in [
                            (on_change.is_some(), "OnChange"),
                            (always.is_some(), "Always"),
                            (run_on_assess.is_some(), "RunOnAssess"),
                            (ignore_errors.is_some(), "IgnoreErrors"),
                        ] {
                            if given {
                                return Err(de::Error::custom(format!(
                                    "{key} belongs to actions (`Action:`), not to attributes (`Detail:`)"
                                )));
                            }
                        }
                        let r#become =
                            r#become.ok_or_else(|| de::Error::missing_field("Become"))?;
                        Ok(Step::Attribute(Attribute::from(
                            detail,
                            r#become,
                            name.flatten(),
                            timeout.flatten(),
                        )))
                    }
                    (None, Some(action)) => Ok(Step::Action(Action {
                        name: name.flatten(),
                        r#become: r#become.unwrap_or(Become::None),
                        action,
                        on_change,
                        always: always.unwrap_or(false),
                        run_on_assess: run_on_assess.unwrap_or(false),
                        ignore_errors: ignore_errors.unwrap_or(false),
                        timeout: timeout.flatten(),
                    })),
                    (Some(_), Some(_)) => Err(de::Error::custom(
                        "an entry has Detail (an attribute) or Action (an action), not both",
                    )),
                    (None, None) => Err(de::Error::custom(
                        "an entry needs Detail (an attribute) or Action (an action)",
                    )),
                }
            }
        }

        deserializer.deserialize_map(StepVisitor)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Step {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Step".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "oneOf": [
                generator.subschema_for::<Attribute>(),
                generator.subschema_for::<Action>(),
            ]
        })
    }
}

/// What became of an action in a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ActionOutcome {
    /// It ran (Apply, or an Assess with `RunOnAssess`); `triggered_by`: the
    /// changed attributes behind it (empty for `Always`).
    Ran {
        triggered_by: Vec<String>,
        outcome: InternalOperationOutcome,
    },
    /// Assess: it would run at an Apply; `because`: the non-compliant
    /// attributes behind it (empty for `Always`).
    WouldRun {
        because: Vec<String>,
    },
    NotTriggered,
    /// After an attribute failed: the run stopped before it, and it was not
    /// triggered.
    NotReached,
    /// The run was cancelled before it.
    Cancelled,
}

/// An action's part in a run, in the run's status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionReport {
    /// Its place in the desired state's list.
    pub index: usize,
    pub name: String,
    /// What it runs (secrets redacted).
    pub operation: Remediation,
    pub ignore_errors: bool,
    pub outcome: ActionOutcome,
}

impl ActionOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActionOutcome::Ran {
                triggered_by: _,
                outcome: InternalOperationOutcome::Success(_),
            } => "ran",
            ActionOutcome::Ran {
                triggered_by: _,
                outcome: InternalOperationOutcome::AllowedFailure(_),
            } => "ran_allowed_failure",
            ActionOutcome::Ran {
                triggered_by: _,
                outcome: InternalOperationOutcome::Failure(_),
            } => "ran_failed",
            ActionOutcome::WouldRun { because: _ } => "would_run",
            ActionOutcome::NotTriggered => "not_triggered",
            ActionOutcome::NotReached => "not_reached",
            ActionOutcome::Cancelled => "cancelled",
        }
    }
}

/// The attributes that trigger an action whose trigger is `trigger`, among
/// `earlier` (explicit `Name`, displayed name) of the attributes before it
/// that changed (Apply) or would change (Assess); `None`: not triggered.
pub(crate) fn triggered_by(
    trigger: &Trigger,
    earlier: &[(Option<String>, String)],
) -> Option<Vec<String>> {
    match trigger {
        Trigger::Always => Some(Vec::new()),
        Trigger::OnChange(names) => {
            let by: Vec<String> = earlier
                .iter()
                .filter(|(explicit, _)| {
                    names.is_empty()
                        || explicit
                            .as_ref()
                            .is_some_and(|explicit| names.contains(explicit))
                })
                .map(|(_, shown)| shown.clone())
                .collect();
            (!by.is_empty()).then_some(by)
        }
    }
}

impl ActionReport {
    /// It ran and failed, and its errors are not ignored.
    pub fn failed(&self) -> bool {
        !self.ignore_errors
            && matches!(
                self.outcome,
                ActionOutcome::Ran {
                    outcome: InternalOperationOutcome::Failure(_),
                    triggered_by: _,
                }
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::DesiredState;

    const STATE: &str = r#"
Attributes:
  - Name: motd
    Become: !None
    Detail: !LineInFile
      FilePath: /tmp/motd
      Line: !Raw "hello"
      State: !Present
        Create: true
  - Name: reload nginx
    Become: !Sudo
    Action: !Service
      Name: nginx
      Do: Reload
    OnChange: [motd]
  - Name: warm cache
    Action: !Command
      Cmd: curl -fsS http://localhost/warm
    Always: true
    RunOnAssess: true
    IgnoreErrors: true
    Timeout: 30s
"#;

    #[test]
    fn attributes_and_actions_share_one_list() {
        let state = DesiredState::from_raw_yaml(STATE).unwrap();
        assert_eq!(state.steps.len(), 3);
        assert_eq!(state.attributes().count(), 1);
        let actions: Vec<&Action> = state.actions().collect();
        assert_eq!(
            actions[0].trigger(),
            Trigger::OnChange(vec!["motd".to_string()])
        );
        assert_eq!(actions[0].r#become, Become::Sudo);
        assert_eq!(actions[1].trigger(), Trigger::Always);
        assert!(actions[1].runs_on_assess());
        assert!(actions[1].ignores_errors());
        assert_eq!(actions[1].timeout(), Duration::from_secs(30));
        assert_eq!(actions[1].r#become, Become::None);
        assert!(state.runs_commands_on_assess());
    }

    #[test]
    fn steps_round_trip_through_yaml_and_json() {
        let state = DesiredState::from_raw_yaml(STATE).unwrap();
        let yaml = yaml_serde::to_string(&state).unwrap();
        let again = DesiredState::from_raw_yaml(&yaml).unwrap();
        assert_eq!(again.steps.len(), 3);
        let json = serde_json::to_string(&state).unwrap();
        let again: DesiredState = serde_json::from_str(&json).unwrap();
        assert_eq!(again.actions().count(), 2);
        assert_eq!(serde_json::to_string(&again).unwrap(), json);
    }

    #[test]
    fn command_is_no_longer_an_attribute() {
        let error = DesiredState::from_raw_yaml(
            "Attributes:\n  - Become: !None\n    Detail: !Command\n      Cmd: ls\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("now an action"), "{error}");
    }

    #[test]
    fn entries_are_one_kind_or_the_other() {
        for (yaml, expected) in [
            ("- Become: !None\n", "needs Detail"),
            (
                "- Become: !None\n  Detail: !Ping {}\n  Action: !Command { Cmd: ls }\n",
                "not both",
            ),
            (
                "- Become: !None\n  Detail: !Ping {}\n  Always: true\n",
                "belongs to actions",
            ),
            ("- Detail: !Ping {}\n", "Become"),
            (
                "- Action: !Command { Cmd: ls }\n  Colour: red\n",
                "unknown field",
            ),
        ] {
            let error = DesiredState::from_raw_yaml(&format!("Attributes:\n{}", indent(yaml)))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{yaml}: {error}");
        }
    }

    fn indent(text: &str) -> String {
        text.lines().map(|l| format!("  {l}\n")).collect()
    }

    #[test]
    fn triggers_are_checked() {
        let both = Action::command(CommandDesiredState::new("ls"), Become::None, None);
        let both = Action {
            always: true,
            on_change: Some(vec!["a".to_string()]),
            ..both
        };
        assert!(both.check().is_err());
        let on_assess =
            Action::command(CommandDesiredState::new("ls"), Become::None, None).run_on_assess(true);
        assert!(on_assess.check().is_err());
        let state = DesiredState::new()
            .with_action(
                Action::command(CommandDesiredState::new("ls"), Become::None, None)
                    .on_change(&["later"]),
            )
            .build();
        assert!(state.check().unwrap_err().to_string().contains("later"));
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/state__action.rs"]
mod proto_conv;
