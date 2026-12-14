//! Attributes and actions on localhost: a config line, a guarded `Exec`, and an
//! action that runs only when the config line changed. Run it twice: the
//! second Apply changes nothing, so the action does not run again.

use regent_sdk::state::action::ActionOutcome;
use regent_sdk::{DesiredState, ManagedHostBuilder};

#[tokio::main]
async fn main() {
    let host_description = r#"---
Id: localhost
Endpoint: localhost
Connection: !Localhost
  UserKind: !CurrentUser
"#;

    let mut managed_host = ManagedHostBuilder::from_raw_yaml(host_description)
        .unwrap()
        .build(None)
        .await
        .unwrap();
    managed_host.connect().await.unwrap();

    let desired_state = DesiredState::from_raw_yaml(
        r#"---
Attributes:
  - Name: demo config
    Become: !None
    Detail: !LineInFile
      FilePath: /tmp/regent-actions-demo.conf
      Line: !Raw "workers = 4"
      State: !Present
        Position: !InsertAfter EOF
        Create: true
  - Name: demo directory
    Become: !None
    Detail: !Exec
      Cmd: mkdir -p /tmp/regent-actions-demo.d
      Creates: /tmp/regent-actions-demo.d
  - Name: reload demo
    Become: !None
    Action: !Command
      Cmd: date >> /tmp/regent-actions-demo.d/reloads
    OnChange: [demo config]
"#,
    )
    .unwrap();

    let status = managed_host
        .apply_desired_state(&desired_state)
        .await
        .unwrap();
    println!("host: {:?}", status.state);
    for action in status.actions() {
        match &action.outcome {
            ActionOutcome::Ran {
                triggered_by,
                outcome,
            } => println!("{} ran (after {triggered_by:?}): {outcome:?}", action.name),
            other => println!("{}: {}", action.name, other.as_str()),
        }
    }
}
