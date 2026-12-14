//! Actions next to attributes (D46) on localhost: triggers, Assess, failures.

use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::state::action::ActionOutcome;
use regent_sdk::{DesiredState, ManagedHost, ManagedHostBuilder};
use std::path::PathBuf;

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("regent-actions-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }

    fn runs(&self) -> usize {
        std::fs::read_to_string(self.0.join("runs"))
            .map(|runs| runs.lines().count())
            .unwrap_or(0)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn host() -> ManagedHost {
    let mut builder = ManagedHostBuilder::new(
        "local",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    builder.set_host_lock(None);
    let mut host = builder.build(None).await.unwrap();
    host.connect().await.unwrap();
    host
}

fn state(scratch: &Scratch, extra: &str) -> DesiredState {
    DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: config
    Become: !None
    Detail: !LineInFile
      FilePath: {config}
      Line: !Raw "workers = 4"
      State: !Present
        Position: !InsertAfter EOF
        Create: true
  - Name: reload
    Become: !None
    Action: !Command
      Cmd: echo reload >> {runs}
    OnChange: [config]
{extra}"#,
        config = scratch.path("app.conf"),
        runs = scratch.path("runs"),
    ))
    .unwrap()
}

fn outcome<'a>(
    status: &'a regent_sdk::state::compliance::ManagedHostStatus,
    name: &str,
) -> &'a ActionOutcome {
    &status
        .actions()
        .iter()
        .find(|action| action.name == name)
        .unwrap_or_else(|| panic!("no action {name} in {:?}", status.actions()))
        .outcome
}

#[tokio::test]
async fn an_action_runs_once_per_change() {
    let scratch = Scratch::new("once");
    let state = state(&scratch, "");
    let mut host = host().await;

    let assessed = host.assess_compliance(&state, false).await.unwrap();
    assert!(assessed.is_non_compliant());
    assert!(matches!(
        outcome(&assessed, "reload"),
        ActionOutcome::WouldRun { because } if because == &["config".to_string()]
    ));
    assert_eq!(scratch.runs(), 0);

    let applied = host.apply_desired_state(&state).await.unwrap();
    assert!(applied.is_remediated());
    assert!(matches!(
        outcome(&applied, "reload"),
        ActionOutcome::Ran { triggered_by, outcome: _ } if triggered_by == &["config".to_string()]
    ));
    assert_eq!(scratch.runs(), 1);

    // Nothing changed: a second Apply (e.g. a redelivered task) runs nothing
    let again = host.apply_desired_state(&state).await.unwrap();
    assert!(again.is_compliant());
    assert!(matches!(
        outcome(&again, "reload"),
        ActionOutcome::NotTriggered
    ));
    assert_eq!(scratch.runs(), 1);
}

#[tokio::test]
async fn a_failed_action_never_changes_compliance() {
    let scratch = Scratch::new("failed");
    let state = state(
        &scratch,
        r#"  - Name: broken
    Become: !None
    Action: !Command
      Cmd: exit 3
    Always: true
  - Name: ignored
    Become: !None
    Action: !Command
      Cmd: exit 4
    Always: true
    IgnoreErrors: true
"#,
    );
    let mut host = host().await;

    let applied = host.apply_desired_state(&state).await.unwrap();
    assert!(applied.is_remediated());
    let failed: Vec<&str> = applied
        .failed_actions()
        .iter()
        .map(|action| action.name.as_str())
        .collect();
    assert_eq!(failed, ["broken"]);
    assert!(matches!(
        outcome(&applied, "ignored"),
        ActionOutcome::Ran {
            triggered_by: _,
            outcome: _
        }
    ));

    // `Always` actions run at every Apply, never in an Assess without RunOnAssess
    let assessed = host.assess_compliance(&state, false).await.unwrap();
    assert!(assessed.is_compliant());
    assert!(matches!(
        outcome(&assessed, "broken"),
        ActionOutcome::WouldRun { because } if because.is_empty()
    ));
}

#[tokio::test]
async fn after_a_failed_attribute_only_triggered_actions_run() {
    let scratch = Scratch::new("stopped");
    let state = state(
        &scratch,
        r#"  - Name: impossible
    Become: !None
    Detail: !Exec
      Cmd: exit 1
      Unless: "false"
  - Name: late config
    Become: !None
    Detail: !Exec
      Cmd: "true"
      Unless: "false"
  - Name: reload again
    Become: !None
    Action: !Command
      Cmd: echo again >> {runs}
    OnChange: [config]
  - Name: after late config
    Become: !None
    Action: !Command
      Cmd: "true"
    OnChange: [late config]
"#
        .replace("{runs}", &scratch.path("runs"))
        .as_str(),
    );
    let mut host = host().await;

    let applied = host.apply_desired_state(&state).await.unwrap();
    assert!(applied.is_failed());
    assert!(matches!(
        outcome(&applied, "reload again"),
        ActionOutcome::Ran {
            triggered_by: _,
            outcome: _
        }
    ));
    assert!(matches!(
        outcome(&applied, "after late config"),
        ActionOutcome::NotReached
    ));
    assert_eq!(scratch.runs(), 2);
}
