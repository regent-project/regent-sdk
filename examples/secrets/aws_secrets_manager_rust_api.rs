use regent_sdk::attribute::utilities::lineinfile::LineInFileDesiredState;
use regent_sdk::hosts::inventory::Inventory;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::{Connection, TargetUser};
use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder, SecretReference};
use regent_sdk::{Attribute, Become, DesiredState};
use std::collections::HashMap;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    let managed_host = ManagedHostBuilder::new(
        "my_managed_host",
        "localhost",
        Some(Connection::Localhost(TargetUser::current_user())),
    );

    let mut inventory = Inventory::from(
        "my_inventory".to_string(),
        HashMap::from([(managed_host.id().to_string(), managed_host)]),
    );

    // We need to provide an AWS SdkConfig object for the Regent SecretProvider to be able to connect to AWS Secretsmanager.
    // This part is not handled by the Regent crate. Refer to official aws_config crate documentation for this.
    let config_aws = aws_config::load_from_env().await;

    // Declare the secret providers first: the desired state refers to them directly
    let env_vars = SecretProvider::env_var("env_vars");
    let aws_prod_account = SecretProvider::aws_secretsmanager("aws_prod_account", config_aws);

    let token_from_aws = LineInFileDesiredState::present_at_top(
        "~/my_token",
        LineInFileDesiredState::raw_line_from_secret(SecretReference::from_provider(
            "arn:aws:secretsmanager:eu-central-1:658712556498:secret:MY_TOKEN_CONTENT-xyz",
            &aws_prod_account,
        )),
        None,
    );

    let last_line_from_env_var = LineInFileDesiredState::present_at_bottom(
        "~/my_token",
        LineInFileDesiredState::raw_line_from_secret(SecretReference::from_provider(
            "LAST_LINE_CONTENT",
            &env_vars,
        )),
        None,
    );

    let desired_state = DesiredState::new()
        .with_attribute(Attribute::lineinfile(
            token_from_aws,
            Become::None,
            Some("token value set in conf file".to_string()),
        ))
        .with_attribute(Attribute::lineinfile(
            last_line_from_env_var,
            Become::None,
            Some("last line from a file".to_string()),
        ))
        .build();

    let secrets_providers_pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&env_vars)
        .add_provider(&aws_prod_account)
        .build()
        .unwrap();

    let mut connected_inventory = inventory.init(Some(secrets_providers_pool)).await.unwrap();

    connected_inventory
        .apply_desired_state(&desired_state)
        .await
        .unwrap();
}
