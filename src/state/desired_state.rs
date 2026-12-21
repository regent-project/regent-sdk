//! Desired state definition
//!
//! This module provides the [`DesiredState`] type, which is the root container
//! for infrastructure definitions in Regent SDK.

use crate::runbook::{RunFrom, Runbook};
use crate::secrets::SecretProvidersPool;
use crate::{RegentError, secrets::SecretReference, state::attribute::Attribute};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display};

/// The root container for infrastructure definitions.
///
/// `DesiredState` represents the desired state of one or more systems. It contains
/// a list of [`Attribute`] instances, each defining a specific resource or configuration.
///
/// # Serialization
///
/// `DesiredState` can be serialized and deserialized as JSON or YAML:
///
/// ```no_run
/// use regent_sdk::state::DesiredState;
/// use regents_sdk::Attribute;
///
/// let desired_state = DesiredState::new()
///     .with_attribute(Attribute::service(/* ... */))
///     .build();
///
/// // Serialize to YAML
/// let yaml = serde_yaml::to_string(&desired_state).unwrap();
///
/// // Deserialize from YAML
/// let desired_state: DesiredState = serde_yaml::from_str(&yaml).unwrap();
/// ```
///
/// # Example
///
/// ```no_run
/// use regent_sdk::state::DesiredState;
/// use regent_sdk::Attribute;
/// use regent_sdk::attribute::system::service::{ServiceDesiredState, ServiceDesiredState};
/// use regent_sdk::Become;
///
/// // Create individual attribute
/// let nginx_service = ServiceDesiredState::builder("nginx")
///     .with_state(ServiceDesiredState::Started)
///     .build()
///     .unwrap();
///
/// // Create desired state
/// let desired_state = DesiredState::new()
///     .with_attribute(Attribute::service(nginx_service, Become::Sudo, None))
///     .with_attribute(Attribute::user(/* ... */))
///     .build();
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DesiredState {
    /// The attributes, in the order they are assessed and applied.
    pub attributes: Vec<Attribute>,
}

impl DesiredState {
    /// Create a new, empty desired state.
    ///
    pub fn new() -> DesiredState {
        DesiredState {
            attributes: Vec::new(),
        }
    }

    pub fn attributes(&self) -> impl Iterator<Item = &Attribute> {
        self.attributes.iter()
    }

    /// The names of the runbooks its attributes call (`Remediate: !Runbook`,
    /// `OnFailure: !Runbook`), sorted, each once: what a task of this state
    /// needs in [`RegentTask::with_runbooks`](crate::task::RegentTask::with_runbooks).
    pub fn runbook_names(&self) -> Vec<String> {
        let names: std::collections::BTreeSet<String> = self
            .attributes
            .iter()
            .flat_map(|attribute| attribute.runbook_calls())
            .map(|call| call.name.clone())
            .collect();
        names.into_iter().collect()
    }

    /// The attributes remediated by a `From: Runner` runbook of `runbooks`:
    /// never remediated where nothing plays the runner's part (regops on its
    /// own, see [`ManagedHost::refuse_runner_runbooks`](crate::ManagedHost::refuse_runner_runbooks)).
    pub fn needing_a_runner(&self, runbooks: &[Runbook]) -> Vec<String> {
        self.attributes
            .iter()
            .filter(|attribute| {
                attribute.runbook_calls().iter().any(|call| {
                    runbooks
                        .iter()
                        .any(|runbook| runbook.name == call.name && runbook.from == RunFrom::Runner)
                })
            })
            .map(|attribute| attribute.name())
            .collect()
    }

    /// Every attribute valid, and every `RestartOn` / `ReloadOn` naming an
    /// attribute placed before it.
    pub fn check(&self) -> Result<(), RegentError> {
        for (index, attribute) in self.attributes.iter().enumerate() {
            attribute.check()?;
            for name in attribute.subscriptions() {
                let earlier = self.attributes[..index]
                    .iter()
                    .any(|a| a.name.as_deref() == Some(name.as_str()));
                if !earlier {
                    return Err(RegentError::IncoherentDesiredState(format!(
                        "attribute {}: RestartOn / ReloadOn name {name}, which is no attribute placed before it",
                        attribute.name()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Chainable method to add an attribute to the desired state.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::state::DesiredState;
    /// use regent_sdk::Attribute;
    ///
    /// let desired_state = DesiredState::new()
    ///     .with_attribute(Attribute::service(/* ... */))
    ///     .with_attribute(Attribute::user(/* ... */))
    ///     .build();
    /// ```
    ///
    pub fn with_attribute(mut self, attribute: Attribute) -> Self {
        self.attributes.push(attribute);
        self
    }

    /// Parse a desired state from raw YAML content.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::state::DesiredState;
    ///
    /// let yaml = r#"
    /// Attributes:
    ///   - Service:
    ///       Name: nginx
    ///       State: Started
    /// "#;
    ///
    /// let desired_state = DesiredState::from_raw_yaml(yaml).unwrap();
    /// ```
    pub fn from_raw_yaml(raw_yaml_content: &str) -> Result<Self, RegentError> {
        match yaml_serde::from_str::<DesiredState>(raw_yaml_content) {
            Ok(desired_state) => {
                desired_state.check()?;
                Ok(desired_state)
            }
            Err(details) => {
                let mut text = details.to_string();
                if text.contains("unknown field `Action`")
                    || text.contains("unknown field `OnChange`")
                {
                    text.push_str(
                        " (desired states hold attributes only: actions belong to runbooks; \
                         a reload after a change is `ReloadOn` / `RestartOn` on the service)",
                    );
                }
                Err(RegentError::FailureToParseContent(text))
            }
        }
    }

    /// Final method of the builder pattern
    ///
    pub fn build(&self) -> DesiredState {
        DesiredState {
            attributes: self.attributes.clone(),
        }
    }
}

/// A parameter that can be either a clear value or a secret reference.
///
/// This enum allows attributes to accept parameters that are either provided
/// directly or retrieved from a secret provider.
///
/// # Example
///
/// ```no_run
///
/// // Clear parameter
/// let param1: Parameter<String> = Parameter::Clear("hello".to_string());
///
/// // Secret parameter
/// let param2: Parameter<String> = Parameter::Secret(
///     SecretReference::from("my_secret", Some("files".to_string()))
/// );
/// ```
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Parameter<T> {
    /// A direct, non-secret value.
    Clear(T),
    /// A reference to a secret in a secret provider.
    Secret(SecretReference),
}

impl<T> Debug for Parameter<T>
where
    T: Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Parameter::Clear(content) => {
                write!(f, "{:?}", content)
            }
            Parameter::Secret(content) => {
                write!(f, "{:?}", content)
            }
        }
    }
}

impl<T> Display for Parameter<T>
where
    T: Display,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Parameter::Clear(content) => {
                write!(f, "{}", content)
            }
            Parameter::Secret(content) => {
                write!(f, "{:?}", content)
            }
        }
    }
}

impl Parameter<String> {
    /// Resolve a string parameter, retrieving from secret provider if needed.
    ///
    /// If the parameter is a clear value, returns it directly.
    /// If the parameter is a secret reference, retrieves the secret from the provider.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::state::desired_state::Parameter;
    /// use regent_sdk::secrets::{SecretProvidersPool, SecretProvider};
    ///
    /// let param = Parameter::Clear("hello".to_string());
    /// let value = param.inner_raw(&None).await.unwrap();
    /// assert_eq!(value, "hello");
    /// ```
    pub async fn inner_raw(
        self,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<String, RegentError> {
        match self {
            Parameter::Clear(content) => Ok(content),
            Parameter::Secret(secret_reference) => match optional_secret_provider {
                Some(secret_providers_pool) => {
                    match secret_providers_pool
                        .get_secret_raw(&secret_reference)
                        .await
                    {
                        Ok(secret) => Ok(secret.inner()),
                        Err(details) => {
                            return Err(RegentError::FailedToGetSecret(format!("{:?}", details)));
                        }
                    }
                }
                None => {
                    return Err(RegentError::WrongInitialization(
                        "Secrets are referenced but no SecretProvider to retrieve them from"
                            .to_string(),
                    ));
                }
            },
        }
    }
}

impl<T: DeserializeOwned> Parameter<T> {
    /// Resolve a parameter, retrieving from secret provider if needed.
    ///
    /// If the parameter is a clear value, returns it directly.
    /// If the parameter is a secret reference, retrieves and deserializes the secret.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::state::desired_state::Parameter;
    /// use regents_sdk::secrets::{SecretProvidersPool, SecretProvider};
    /// use serde::Deserialize;
    ///
    /// #[derive(Deserialize)]
    /// struct Config {
    ///     api_key: String,
    /// }
    ///
    /// // Assuming we have a provider
    /// let param: Parameter<Config> = Parameter::Secret(/* ... */);
    /// let config: Config = param.inner(&Some(pool)).await.unwrap();
    /// ```
    pub async fn inner(
        self,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<T, RegentError> {
        match self {
            Parameter::Clear(content) => Ok(content),
            Parameter::Secret(secret_reference) => match optional_secret_provider {
                Some(secret_providers_pool) => {
                    match secret_providers_pool
                        .get_secret_typed::<T>(&secret_reference)
                        .await
                    {
                        Ok(secret) => Ok(secret.inner()),
                        Err(details) => {
                            return Err(RegentError::FailedToGetSecret(format!("{:?}", details)));
                        }
                    }
                }
                None => {
                    return Err(RegentError::WrongInitialization(
                        "Secrets are referenced but no SecretProvider to retrieve them from"
                            .to_string(),
                    ));
                }
            },
        }
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/state__desired_state.rs"]
mod proto_conv;

#[cfg(test)]
mod d63_tests {
    use super::*;

    #[test]
    fn a_former_action_points_to_runbooks() {
        let error = DesiredState::from_raw_yaml(
            "Attributes:\n  - Name: reload\n    Become: !Sudo\n    Action: !Service\n      Name: nginx\n      Do: Reload\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("runbooks"), "{error}");
    }

    #[test]
    fn subscriptions_name_earlier_attributes() {
        let state = |config_first: bool| {
            let config = "  - Name: nginx config\n    Become: !None\n    Detail: !Ping {}\n";
            let nginx = "  - Name: nginx\n    Become: !Sudo\n    Detail: !Service\n      Name: nginx\n      State: Started\n      Enabled: true\n      ReloadOn: [nginx config]\n";
            let body = if config_first {
                format!("{config}{nginx}")
            } else {
                format!("{nginx}{config}")
            };
            DesiredState::from_raw_yaml(&format!("Attributes:\n{body}"))
        };
        assert!(state(true).is_ok());
        let error = state(false).unwrap_err().to_string();
        assert!(error.contains("no attribute placed before it"), "{error}");
    }

    #[test]
    fn unknown_keys_are_refused() {
        let error = DesiredState::from_raw_yaml(
            "Attributes:\n  - Become: !None\n    Colour: red\n    Detail: !Ping {}\n",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("unknown field `Colour`"), "{error}");
    }
}
