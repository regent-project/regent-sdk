use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::TargetUser;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};

#[tokio::main]
async fn main() {
    let secret_providers =
        SecretProvidersPool::with_default_provider(&SecretProvider::env_var("env_vars"));

    let mut managed_host = ManagedHostBuilder::new(
        "<host-id>",
        "<address:port>",
        Some(Connection::Localhost(TargetUser::current_user())),
    )
    .build(Some(secret_providers))
    .await
    .unwrap();

    assert!(managed_host.connect().await.is_ok());

    // What kind of OS are we dealing with ?
    match managed_host.gather_facts().await {
        Ok(()) => {
            println!("host facts : {:?}", managed_host.get_host_facts());
        }
        Err(error_detail) => {
            println!("Unable to collect host facts : {:?}", error_detail);
        }
    }
}
