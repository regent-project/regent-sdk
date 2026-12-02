use regent_sdk::Become;
use regent_sdk::attribute::package::apt::AptDesiredState;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::TargetUser;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};
use regent_sdk::{Attribute, DesiredState};

#[tokio::main]
async fn main() {
    let secret_providers =
        SecretProvidersPool::with_default_provider(&SecretProvider::env_var("env_vars"));

    let mut managed_host = ManagedHostBuilder::new(
        "<host-id>",
        "<host-endpoint>:<port>",
        Some(Connection::Localhost(TargetUser::current_user())),
    )
    .build(Some(secret_providers))
    .await
    .unwrap();

    assert!(managed_host.connect().await.is_ok());

    let apache_desired_state = AptDesiredState::package_present("apache2");

    let desired_state = DesiredState::new()
        .with_attribute(Attribute::apt(apache_desired_state, Become::Sudo, None))
        .build();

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
