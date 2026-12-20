//! IIS and Windows feature attributes (D63 step 4): read from YAML, and
//! refused on a host that is not Windows. Running them needs a Windows host
//! (not tested here).

use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::{Connection, DesiredState, Runbook, TargetUser};

const STATE: &str = r#"
Attributes:
  - Name: iis
    Become: !None
    Detail: !WindowsFeature { Name: Web-Server, State: Present, IncludeManagementTools: true }
  - Name: myapp pool
    Become: !None
    Detail: !IisAppPool
      Name: MyAppPool
      State: Started
      StartMode: AlwaysRunning
      ManagedRuntimeVersion: v4.0
      Recycling: { PeriodicRestart: 0s, Schedule: ['03:00'] }
      RestartOn: [iis]
      Liveness:
        AnyOf:
          - !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200] }
          - !Http { Url: 'http://localhost/myapp/api/ping?db=stock', Status: [200] }
        Timeout: 10s
        OnFailure: !Runbook { Name: trace-then-recycle, Inputs: { pool: MyAppPool } }
    Retries: 2
    Delay: 10s
  - Name: myapp site
    Become: !None
    Detail: !IisSite
      Name: MyApp
      State: Started
      PhysicalPath: 'C:\inetpub\myapp'
      ApplicationPool: MyAppPool
      Bindings:
        - { Protocol: http, Port: 80 }
"#;

const RUNBOOK: &str = r#"
Name: trace-then-recycle
From: Host
Inputs:
  pool: { Type: String, Required: true }
Actions:
  - Name: recycle
    Detail: !IisAppPool { Name: '{{ inputs.pool }}', Do: Recycle }
"#;

#[test]
fn the_yaml_forms_are_read_and_checked() {
    let state = DesiredState::from_raw_yaml(STATE).unwrap();
    state.check().unwrap();
    let runbooks = [Runbook::from_yaml(RUNBOOK).unwrap()];
    runbooks[0].check().unwrap();
    assert!(state.needing_a_runner(&runbooks).is_empty());
    let again = DesiredState::from_raw_yaml(&yaml_serde::to_string(&state).unwrap()).unwrap();
    assert_eq!(
        yaml_serde::to_string(&again).unwrap(),
        yaml_serde::to_string(&state).unwrap()
    );
}

#[tokio::test]
async fn hosts_other_than_windows_are_refused() {
    let mut builder = ManagedHostBuilder::new(
        "local",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );
    builder.set_host_lock(None);
    let mut host = builder.build(None).await.unwrap();
    host.connect().await.unwrap();
    host.gather_facts().await.unwrap();
    host.set_runbooks(vec![Runbook::from_yaml(RUNBOOK).unwrap()]);
    let state = DesiredState::from_raw_yaml(STATE).unwrap();
    let error = format!("{:?}", host.assess_compliance(&state, false).await);
    assert!(error.contains("needs a Windows host"), "{error}");
}
