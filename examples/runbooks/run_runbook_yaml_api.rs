//! A runbook run on its own: tell a chat channel, from the runner, that a
//! host's application pool is being recycled. The webhook's URL is a secret
//! input, resolved at run time and redacted from the report.

use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder};
use regent_sdk::task::CancellationToken;
use regent_sdk::{Runbook, RunbookCall};

#[tokio::main]
async fn main() {
    let env = SecretProvider::env_var("env");
    let secrets_providers_pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&SecretProvider::files("files"))
        .add_provider(&env)
        .build()
        .unwrap();

    let host_description = r#"---
Id: <host-id>
Endpoint: <address:port>
Connection: !Ssh2
  AuthMethod: !UsernamePassword
    SecRef: /path/to/credentials/secret
    Provider: files
"#;

    let mut managed_host = ManagedHostBuilder::from_raw_yaml(host_description)
        .unwrap()
        .build(Some(secrets_providers_pool))
        .await
        .unwrap();
    managed_host.connect().await.unwrap();

    let announce = Runbook::from_yaml(
        r#"---
Name: announce
From: Runner
Inputs:
  webhook: { Type: Secret, Required: true }
  pool: { Type: String, Default: MyAppPool }
Actions:
  - Detail: !Script
      Interpreter: Bash
      Inline: |
        jq -n --arg text "Recycling $REGENT_INPUT_POOL on $REGENT_HOST_ID" '{text: $text}' |
          curl -sSf -H 'Content-Type: application/json' --data-binary @- "$REGENT_INPUT_WEBHOOK"
"#,
    )
    .unwrap();
    managed_host.set_runbooks(vec![announce]);

    let call: RunbookCall = yaml_serde::from_str(
        r#"---
Name: announce
Inputs:
  webhook: { SecRef: CHAT_WEBHOOK_URL, Provider: env }
"#,
    )
    .unwrap();
    let report = managed_host
        .run_runbook(&call, &CancellationToken::new())
        .await
        .unwrap();

    println!("{}", report.summary());
    for action in &report.actions {
        println!(
            "{}: exit {:?}\n{}{}",
            action.name, action.exit_code, action.stdout, action.stderr
        );
    }
}
