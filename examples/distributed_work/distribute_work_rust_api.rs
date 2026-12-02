use regent_sdk::Become;
use regent_sdk::attribute::package::pacman::PacmanDesiredState;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::TargetUser;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};
use regent_sdk::task::Mode;
use regent_sdk::task::{RegentTask, RegentTaskReport};
use regent_sdk::{Attribute, DesiredState};

#[tokio::main]
async fn main() {
    // Sending end
    let serialized_regent_task = create_a_regent_task();
    println!("{:?}", serialized_regent_task);
    // ...
    // Pass this content across a network or gRPC or RabbitMQ...
    // ...

    // Receiving end
    let secret_providers =
        SecretProvidersPool::with_default_provider(&SecretProvider::env_var("env_vars"));

    let regent_task_report =
        run_a_given_regent_task(serialized_regent_task, Some(secret_providers)).await;
    println!("{:?}", regent_task_report);
}

fn create_a_regent_task() -> String {
    let managed_host_builder = ManagedHostBuilder::new(
        "<host-id>",
        "<address:port>",
        Some(Connection::Localhost(TargetUser::user(
            "MY_CREDENTIALS_ENV_VAR_NAME",
            Some("env_vars".to_string()),
        ))),
    );

    let apache_desired_state = PacmanDesiredState::package_present("apache");

    let desired_state = DesiredState::new()
        .with_attribute(Attribute::pacman(apache_desired_state, Become::Sudo, None))
        .build();

    let regent_task = RegentTask::from(managed_host_builder, desired_state, Mode::Assess);

    serde_json::to_string(&regent_task).unwrap()
}

async fn run_a_given_regent_task(
    raw_regent_task: String,
    secret_provider: Option<SecretProvidersPool>,
) -> RegentTaskReport {
    let mut regent_task = serde_json::from_str::<RegentTask>(&raw_regent_task).unwrap();

    regent_task.run(secret_provider).await
}
