use regent_sdk::DesiredState;
use regent_sdk::hosts::inventory::Inventory;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};
use tracing_subscriber;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    let yaml_inventory_builder = r#"---
DefaultConnection: !Ssh2
    AuthMethod: !Key
        Username: regenter
        Key:
            SecRef: ./ssh/private.key

GlobalVars:
    package_name: httpd
    service_name: bluetooth

Hosts:
  - Id: my_managed_host
    Endpoint: localhost
    Connection: !Ssh2
      AuthMethod: !UsernamePassword
        SecRef: ./dev/credentials.secret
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
      Line: !Raw A_VERY_LONG_TOKEN

  - Name: bluetooth available
    Become: !None
    Detail: !Service
      Name: "{{ service_name }}"
      State: Started
      Enabled: true
"#;

    let desired_state = match DesiredState::from_raw_yaml(desired_state_description) {
        Ok(state) => state,
        Err(error_detail) => {
            println!("Wrong yaml content : {:?}", error_detail);
            std::process::exit(1);
        }
    };

    let secret_providers =
        SecretProvidersPool::with_default_provider(&SecretProvider::files("files"));

    // Open connections within this Inventory
    let mut connected_inventory = inventory.init(Some(secret_providers)).await.unwrap();

    match connected_inventory
        .apply_desired_state(&desired_state)
        .await
    {
        Ok(inventory_compliance) => {
            for (host_id, compliance_status) in inventory_compliance {
                if compliance_status.is_compliant() {
                    // Do something with that information
                } else {
                    // This host was not compliant. Actions have been taken to remedy this situation.
                    // You have access to what was done :
                    // - in realtime through tracing events created on the fly
                    // - after the fact with this :
                    for (remediation, remediation_outcome) in compliance_status.changes() {
                        println!("*** {:?} -> {:?}", remediation, remediation_outcome);
                    }
                }
            }
        }
        Err(error_detail) => {
            // Something went seriously wrong and forbade from even trying to assess/apply.
        }
    }
}
