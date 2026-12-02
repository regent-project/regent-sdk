use regent_sdk::DesiredState;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};
use regent_sdk::task::Mode;
use regent_sdk::task::{RegentTask, RegentTaskReport};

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
    let host_description = r#"---
Id: <host-id>
Endpoint: <address:port>
Connection: !Localhost
  UserKind: !User
    SecRef: MY_CREDENTIALS_ENV_VAR_NAME
    Provider: env_vars
"#;

    let managed_host_builder = ManagedHostBuilder::from_raw_yaml(host_description).unwrap();

    let desired_state_description = r#"---
Attributes:
  - Name: apache package is installed
    Become: !Sudo
    Detail: !Pacman
      Package: apache
      State: Present
"#;

    let desired_state = DesiredState::from_raw_yaml(desired_state_description).unwrap();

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
