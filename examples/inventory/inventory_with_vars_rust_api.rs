use regent_sdk::attribute::system::service::ServiceDesiredState;
use regent_sdk::attribute::utilities::lineinfile::LineInFileDesiredState;
use regent_sdk::hosts::inventory::Inventory;
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::ssh2::Ssh2Auth;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool, SecretReference};
use regent_sdk::{Attribute, Become, DesiredState};
use std::collections::HashMap;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().init();

    let files = SecretProvider::files("files");
    let secret_providers = SecretProvidersPool::with_default_provider(&files);

    // Describe the hosts, with the variables available in their desired state
    let mut managed_host = ManagedHostBuilder::new(
        "my_managed_host",
        "localhost",
        Some(Connection::Ssh2(Ssh2Auth::username_password(
            SecretReference::from_provider("./dev/credentials.secret", &files),
        ))),
    );
    managed_host.set_host_vars(Some(HashMap::from([
        ("package_name".to_string(), "httpd".to_string()),
        ("service_name".to_string(), "bluetooth".to_string()),
    ])));

    let mut inventory = Inventory::from(
        "my_inventory".to_string(),
        HashMap::from([(managed_host.id().to_string(), managed_host)]),
    );

    let token_is_set = LineInFileDesiredState::present_at_top(
        "~/my_token",
        LineInFileDesiredState::raw_line_from_str("A_VERY_LONG_TOKEN"),
        None,
    );

    // "{{ service_name }}" is rendered with the variables of each host
    let service_is_available = ServiceDesiredState::started_and_enabled("{{ service_name }}");

    let desired_state = DesiredState::new()
        .with_attribute(Attribute::lineinfile(
            token_is_set,
            Become::None,
            Some("token value set in conf file".to_string()),
        ))
        .with_attribute(Attribute::service(
            service_is_available,
            Become::None,
            Some("bluetooth available".to_string()),
        ))
        .build();

    // Open connections within this Inventory
    let mut connected_inventory = inventory.init(Some(secret_providers)).await.unwrap();

    match connected_inventory
        .apply_desired_state(&desired_state)
        .await
    {
        Ok(inventory_compliance) => {
            for (_host_id, compliance_status) in inventory_compliance {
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
            println!("Unable to apply the desired state : {:?}", error_detail);
        }
    }
}
