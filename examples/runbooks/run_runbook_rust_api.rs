//! A runbook run on its own: tell a chat channel, from the runner, that a
//! host's application pool is being recycled. The webhook's URL is a secret
//! input, resolved at run time and redacted from the report.

use std::collections::BTreeMap;

use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::ssh2::Ssh2Auth;
use regent_sdk::runbook::{
    ActionDetail, InputDecl, InputType, InputValue, Interpreter, RunFrom, RunbookAction,
    ScriptAction,
};
use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder, SecretReference};
use regent_sdk::task::CancellationToken;
use regent_sdk::{Runbook, RunbookCall};

#[tokio::main]
async fn main() {
    let files = SecretProvider::files("files");
    let env = SecretProvider::env_var("env");
    let secrets_providers_pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&files)
        .add_provider(&env)
        .build()
        .unwrap();

    let mut managed_host = ManagedHostBuilder::new(
        "<host-id>",
        "<address:port>",
        Some(Connection::Ssh2(Ssh2Auth::username_password(
            SecretReference::from_provider("/path/to/credentials/secret", &files),
        ))),
    )
    .build(Some(secrets_providers_pool))
    .await
    .unwrap();
    managed_host.connect().await.unwrap();

    let input = |r#type, required, default| InputDecl {
        r#type,
        required,
        default,
        description: None,
    };
    let announce = Runbook {
        name: "announce".to_string(),
        from: RunFrom::Runner,
        inputs: BTreeMap::from([
            ("webhook".to_string(), input(InputType::Secret, true, None)),
            (
                "pool".to_string(),
                input(
                    InputType::String,
                    false,
                    Some(InputValue::Text("MyAppPool".to_string())),
                ),
            ),
        ]),
        timeout: None,
        actions: vec![RunbookAction::new(ActionDetail::Script(ScriptAction {
            interpreter: Interpreter::Bash,
            inline: Some(
                "jq -n --arg text \"Recycling $REGENT_INPUT_POOL on $REGENT_HOST_ID\" '{text: $text}' |\n  curl -sSf -H 'Content-Type: application/json' --data-binary @- \"$REGENT_INPUT_WEBHOOK\"\n"
                    .to_string(),
            ),
            file: None,
            render: false,
        }))],
    };
    announce.check().unwrap();
    managed_host.set_runbooks(vec![announce]);

    let call = RunbookCall::new("announce").with_input(
        "webhook",
        InputValue::Secret(SecretReference::from_provider("CHAT_WEBHOOK_URL", &env)),
    );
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
