//! Re-check after remediation and `Retries` / `Delay` (D63) on localhost,
//! with checks remediated by runbooks.

use regent_sdk::hosts::live::AttributeVerdict;
use regent_sdk::hosts::managed_host::DEFAULT_RETRY_DELAY;
use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::state::compliance::{AttributeReport, ManagedHostStatus};
use regent_sdk::{DesiredState, ManagedHost, ManagedHostBuilder, Runbook};
use std::path::PathBuf;
use std::time::Duration;

struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("regent-recheck-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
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
    host.set_runbooks(vec![
        Runbook::from_yaml(
            "Name: touch\nFrom: Host\nInputs:\n  path: { Type: String, Required: true }\nActions:\n  - Detail: !Command { Cmd: 'touch \"$REGENT_INPUT_PATH\"' }\n",
        )
        .unwrap(),
        Runbook::from_yaml("Name: nothing\nFrom: Host\nActions:\n  - Detail: !Command { Cmd: 'true' }\n")
            .unwrap(),
    ]);
    host
}

fn report<'a>(status: &'a ManagedHostStatus, name: &str) -> &'a AttributeReport {
    status
        .attributes()
        .iter()
        .find(|attribute| attribute.name == name)
        .unwrap_or_else(|| panic!("no attribute {name} in {:?}", status.attributes()))
}

#[tokio::test]
async fn a_fixed_attribute_is_rechecked_compliant() {
    let scratch = Scratch::new("fixed");
    let state = DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: marker
    Become: !None
    Detail: !CommandCheck {{ Cmd: test -f {marker} }}
    Remediate: !Runbook {{ Name: touch, Inputs: {{ path: {marker} }} }}
"#,
        marker = scratch.path("marker"),
    ))
    .unwrap();
    let mut host = host().await;

    let status = host.apply_desired_state(&state).await.unwrap();

    assert!(status.is_remediated(), "{status:?}");
    assert_eq!(
        report(&status, "marker").recheck,
        Some(AttributeVerdict::Compliant)
    );
}

#[tokio::test]
async fn a_remediation_that_fixes_nothing_fails_and_stops_the_apply() {
    let scratch = Scratch::new("unfixed");
    let state = DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: never
    Become: !None
    Detail: !CommandCheck {{ Cmd: "false" }}
    Remediate: !Runbook {{ Name: nothing }}
  - Name: later
    Become: !None
    Detail: !CommandCheck {{ Cmd: test -f {later} }}
    Remediate: !Runbook {{ Name: touch, Inputs: {{ path: {later} }} }}
"#,
        later = scratch.path("later"),
    ))
    .unwrap();
    let mut host = host().await;

    let status = host.apply_desired_state(&state).await.unwrap();

    assert!(status.is_failed(), "{status:?}");
    assert!(matches!(
        report(&status, "never").recheck,
        Some(AttributeVerdict::NonCompliant { remediations: 1 })
    ));
    assert!(!std::path::Path::new(&scratch.path("later")).exists());
}

#[tokio::test]
async fn recheck_false_trusts_the_remediation() {
    let state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: never
    Become: !None
    Recheck: false
    Detail: !CommandCheck { Cmd: "false" }
    Remediate: !Runbook { Name: nothing }
"#,
    )
    .unwrap();
    let mut host = host().await;

    let status = host.apply_desired_state(&state).await.unwrap();

    assert!(status.is_remediated(), "{status:?}");
    assert_eq!(report(&status, "never").recheck, None);
}

#[tokio::test]
async fn retries_assess_again_until_compliant() {
    let scratch = Scratch::new("retries");
    let state = DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: third time
    Become: !None
    Retries: 2
    Delay: 10ms
    Detail: !CommandCheck
      Cmd: echo x >> {count}; test $(wc -l < {count}) -ge 3
"#,
        count = scratch.path("count"),
    ))
    .unwrap();
    let mut host = host().await;

    let status = host.assess_compliance(&state, false).await.unwrap();

    assert!(status.is_compliant(), "{status:?}");
}

#[tokio::test]
async fn retries_give_up_after_the_last_one() {
    let scratch = Scratch::new("give-up");
    let state = DesiredState::from_raw_yaml(&format!(
        r#"---
Attributes:
  - Name: fourth time
    Become: !None
    Retries: 2
    Delay: 10ms
    Detail: !CommandCheck
      Cmd: echo x >> {count}; test $(wc -l < {count}) -ge 4
"#,
        count = scratch.path("count"),
    ))
    .unwrap();
    let mut host = host().await;

    let status = host.assess_compliance(&state, false).await.unwrap();

    assert!(status.is_non_compliant(), "{status:?}");
    let assessments = std::fs::read_to_string(scratch.path("count")).unwrap();
    assert_eq!(assessments.lines().count(), 3);
}

#[test]
fn defaults_are_not_serialized() {
    let state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: plain
    Become: !None
    Detail: !CommandCheck { Cmd: "true" }
  - Name: tuned
    Become: !None
    Retries: 3
    Delay: 2s
    Recheck: false
    Detail: !CommandCheck { Cmd: "true" }
"#,
    )
    .unwrap();

    let yaml = yaml_serde::to_string(&state).unwrap();

    assert_eq!(yaml.matches("Retries").count(), 1, "{yaml}");
    assert_eq!(yaml.matches("Recheck: false").count(), 1, "{yaml}");
    assert!(!yaml.contains("Recheck: true"), "{yaml}");
    assert!(yaml.contains("Delay: 2s"), "{yaml}");
}

#[test]
fn the_delay_defaults_to_the_attributes_own() {
    let state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: generic
    Become: !None
    Detail: !CommandCheck { Cmd: "true" }
  - Name: package
    Become: !Sudo
    Detail: !Apt
      Package: htop
      State: Present
  - Name: tuned
    Become: !Sudo
    Delay: 1s
    Detail: !Apt
      Package: htop
      State: Present
"#,
    )
    .unwrap();

    let delays: Vec<Duration> = state.attributes().map(|a| a.delay()).collect();

    assert_eq!(
        delays,
        [
            DEFAULT_RETRY_DELAY,
            Duration::from_secs(10),
            Duration::from_secs(1)
        ]
    );
}
