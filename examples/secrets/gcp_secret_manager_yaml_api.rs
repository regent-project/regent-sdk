use regent_sdk::DesiredState;
use regent_sdk::hosts::inventory::Inventory;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPoolBuilder};
use tracing_subscriber;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    let yaml_inventory_builder = r#"---
DefaultConnection: !Localhost
    UserKind: !CurrentUser

Hosts:
  - Id: my_managed_host
    Endpoint: localhost
"#;

    let mut inventory = Inventory::from_raw_yaml(yaml_inventory_builder).unwrap();

    let desired_state_description = r#"---
Attributes:
  - Name: token value set in conf file
    Become: !None
    Detail: !LineInFile
      FilePath: ~/my_token
      State: !Present
        Position: !InsertBefore BOF
      Line: !Raw
        SecRef: projects/1020394869318/secrets/MY_VERY_LONG_TOKEN/versions/latest
        Provider: gpc_secret_manager
"#;

    let desired_state = DesiredState::from_raw_yaml(desired_state_description).unwrap();

    // Authentication is handled outside of this crate. For GCP, we run '$ gcloud auth application-default login' prior to running this example.
    let secrets_providers_pool = SecretProvidersPoolBuilder::new()
        .with_default_provider(&SecretProvider::env_var("env_vars"))
        .add_provider(
            &SecretProvider::gcp_secretmanager("gpc_secret_manager")
                .await
                .unwrap(),
        )
        .build()
        .unwrap();

    let mut connected_inventory = inventory.init(Some(secrets_providers_pool)).await.unwrap();

    connected_inventory
        .apply_desired_state(&desired_state)
        .await
        .unwrap();
}
