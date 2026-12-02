use regent_sdk::DesiredState;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};

#[tokio::main]
async fn main() {
    let secret_providers =
        SecretProvidersPool::with_default_provider(&SecretProvider::env_var("env_vars"));

    let host_description = r#"---
Id: <host-id>
Endpoint: <host-endpoint>:<port>
Connection: !Localhost
  UserKind: CurrentUser
"#;

    let mut managed_host = ManagedHostBuilder::from_raw_yaml(host_description)
        .unwrap()
        .build(Some(secret_providers))
        .await
        .unwrap();

    assert!(managed_host.connect().await.is_ok());

    let desired_state_description = r#"---
Attributes:
  - Name: apache2 package is installed
    Become: !Sudo
    Detail: !Apt
      Package: apache2
      State: Present
"#;

    let desired_state = DesiredState::from_raw_yaml(desired_state_description).unwrap();

    match managed_host.assess_compliance(&desired_state, true).await {
        Ok(compliance_status) => {
            if compliance_status.is_compliant() {
                println!("Congratulations, host is already compliant !");
            } else {
                println!(
                    "Oups ! Host is not compliant. Here is the list of required remediations : {:#?}",
                    compliance_status.all_remediations()
                );

                // If not, try once to apply the desired state
                match managed_host.apply_desired_state(&desired_state).await {
                    Ok(outcome) => {
                        println!("Apply outcome : {:#?}", outcome.changes());
                    }
                    Err(error_detail) => {
                        println!(
                            "Unable to try to apply the desired state : {:#?}",
                            error_detail
                        );
                    }
                }
            }
        }
        Err(error_detail) => {
            println!("Failed to assess compliance : {:?}", error_detail);
        }
    }
}
