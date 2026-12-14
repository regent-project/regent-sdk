//! Same as `actions_yaml_api`, built with the Rust API.

use regent_sdk::attribute::shell::command::CommandDesiredState;
use regent_sdk::attribute::shell::exec::ExecDesiredState;
use regent_sdk::attribute::utilities::lineinfile::LineInFileDesiredState;
use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::state::action::ActionOutcome;
use regent_sdk::{Action, Attribute, Become, DesiredState, ManagedHostBuilder};

#[tokio::main]
async fn main() {
    let mut managed_host = ManagedHostBuilder::new(
        "localhost",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    )
    .build(None)
    .await
    .unwrap();
    managed_host.connect().await.unwrap();

    let desired_state = DesiredState::new()
        .with_attribute(Attribute::lineinfile(
            LineInFileDesiredState::present_at_bottom(
                "/tmp/regent-actions-demo.conf",
                LineInFileDesiredState::raw_line_from_str("workers = 4"),
                Some(true),
            ),
            Become::None,
            Some("demo config".to_string()),
        ))
        .with_attribute(Attribute::exec(
            ExecDesiredState::creates(
                "mkdir -p /tmp/regent-actions-demo.d",
                "/tmp/regent-actions-demo.d",
            ),
            Become::None,
            Some("demo directory".to_string()),
        ))
        .with_action(
            Action::command(
                CommandDesiredState::new("date >> /tmp/regent-actions-demo.d/reloads"),
                Become::None,
                Some("reload demo".to_string()),
            )
            .on_change(&["demo config"]),
        )
        .build();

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
