use regent_sdk::Become;
use regent_sdk::attribute::ai::ollama::{OllamaApiConfig, OllamaDesiredState, OllamaModel};
use regent_sdk::attribute::gpu::nvidia_driver::{NvidiaDriverConfig, NvidiaDriverDesiredState};
use regent_sdk::attribute::network::iptables::IptablesDesiredState;
use regent_sdk::attribute::system::service::ServiceDesiredState;
use regent_sdk::attribute::system::storage::{StorageDesiredState, Threshold};
use regent_sdk::hosts::managed_host::ManagedHostBuilder;
use regent_sdk::hosts::transports::Connection;
use regent_sdk::hosts::transports::ssh2::Ssh2Auth;
use regent_sdk::secrets::SecretReference;
use regent_sdk::secrets::{SecretProvider, SecretProvidersPool};
use regent_sdk::{Attribute, DesiredState};
use std::time::Duration;
use tracing::{error, info, warn};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    info!("Let's handle an inference server from Rust code");

    let file = SecretProvider::files("file");
    let secret_providers = SecretProvidersPool::with_default_provider(&file);

    let mut managed_host = ManagedHostBuilder::new(
        "srv-inference",
        "<host-address>",
        Some(Connection::Ssh2(Ssh2Auth::key(
            "inference",
            SecretReference::from_provider("<ssh-private-key-path>", &file),
        ))),
    )
    .build(Some(secret_providers))
    .await
    .unwrap();

    assert!(managed_host.connect().await.is_ok());

    let nvidia_driver_is_installed = NvidiaDriverDesiredState::present(
        NvidiaDriverConfig::new()
            .with_proprietary_kernel_modules(580)
            .unwrap(),
    );

    let ollama_is_installed = OllamaDesiredState::present_with_config_and_models(
        OllamaApiConfig::new().with_listening_endpoint("0.0.0.0:11434"),
        vec![OllamaModel::present("qwen2.5:1.5b")],
    );

    let ollama_service_is_running = ServiceDesiredState::started_and_enabled("ollama");

    let port_is_open = IptablesDesiredState::allow_tcp_port(11434, Some(1));

    let mut docker_storage_watch =
        StorageDesiredState::watch_mountpoint("/var/lib/docker", Threshold::PercentUsed(95));
    docker_storage_watch.with_cleanup(vec![
        "docker system prune -af".to_string(),
        "journalctl --vacuum-time=3d".to_string(),
    ]);

    let desired_state = DesiredState::new()
        .with_attribute(
            Attribute::nvidia_driver(
                nvidia_driver_is_installed,
                Become::Sudo,
                Some("NVIDIA driver is installed".to_string()),
            )
            .with_timeout(Duration::from_secs(3600)),
        )
        .with_attribute(
            Attribute::ollama(
                ollama_is_installed,
                Become::Sudo,
                Some("Ollama is installed with the Qwen2.5 1.5B model".to_string()),
            )
            .with_timeout(Duration::from_secs(1800)),
        )
        .with_attribute(
            Attribute::service(
                ollama_service_is_running,
                Become::Sudo,
                Some("Ollama service is running and enabled at boot".to_string()),
            )
            .with_timeout(Duration::from_secs(300)),
        )
        .with_attribute(
            Attribute::iptables(port_is_open, Become::Sudo, Some("Port is open".to_string()))
                .with_timeout(Duration::from_secs(300)),
        )
        .with_attribute(
            Attribute::storage(
                docker_storage_watch,
                Become::Sudo,
                Some("Docker storage has at least 5% free on /var/lib/docker".to_string()),
            )
            .with_timeout(Duration::from_secs(300)),
        )
        .build();

    match managed_host.assess_compliance(&desired_state, true).await {
        Ok(compliance_status) => {
            if compliance_status.is_compliant() {
                info!("Congratulations, host is already compliant !");
            } else {
                warn!(
                    "Oups ! Host is not compliant. Here is the list of required remediations : {:#?}",
                    compliance_status.all_remediations()
                );

                // If not, try once to apply the desired state
                match managed_host.apply_desired_state(&desired_state).await {
                    Ok(outcome) => {
                        info!("Apply outcome : {:#?}", outcome.changes());
                    }
                    Err(error_detail) => {
                        error!(
                            "Unable to try to apply the desired state : {:#?}",
                            error_detail
                        );
                    }
                }
            }
        }
        Err(error_detail) => {
            error!("Failed to assess compliance : {:?}", error_detail);
        }
    }
}
