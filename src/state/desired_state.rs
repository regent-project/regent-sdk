//! Desired state definition
//!
//! This module provides the [`DesiredState`] type, which is the root container
//! for infrastructure definitions in Regent SDK.

use crate::secrets::SecretProvidersPool;
use crate::state::action::{Action, Step, Trigger};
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
    /// Attributes and [actions](crate::state::action), in order (YAML key
    /// `Attributes`).
    #[serde(rename = "Attributes")]
    pub steps: Vec<Step>,
}

impl DesiredState {
    /// Create a new, empty desired state.
    ///
    pub fn new() -> DesiredState {
        DesiredState { steps: Vec::new() }
    }

    pub fn attributes(&self) -> impl Iterator<Item = &Attribute> {
        self.steps.iter().filter_map(Step::as_attribute)
    }

    pub fn actions(&self) -> impl Iterator<Item = &Action> {
        self.steps.iter().filter_map(Step::as_action)
    }

    /// Some action runs during an Assess (`RunOnAssess`).
    pub fn runs_commands_on_assess(&self) -> bool {
        self.actions().any(Action::runs_on_assess)
    }

    pub fn with_action(mut self, action: Action) -> Self {
        self.steps.push(Step::Action(action));
        self
    }

    /// Every step valid, and every `OnChange` naming an attribute placed
    /// before its action.
    pub fn check(&self) -> Result<(), RegentError> {
        for (index, step) in self.steps.iter().enumerate() {
            match step {
                Step::Attribute(attribute) => attribute.check()?,
                Step::Action(action) => {
                    action.check()?;
                    if let Trigger::OnChange(names) = action.trigger() {
                        for name in names {
                            let earlier = self.steps[..index].iter().any(|s| {
                                s.as_attribute()
                                    .is_some_and(|a| a.name.as_deref() == Some(name.as_str()))
                            });
                            if !earlier {
                                return Err(RegentError::IncoherentDesiredState(format!(
                                    "action {}: OnChange names {name}, which is no attribute placed before it",
                                    action.name()
                                )));
                            }
                        }
                    }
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
        self.steps.push(Step::Attribute(attribute));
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
            Err(detailss) => Err(RegentError::FailureToParseContent(format!("{}", detailss))),
        }
    }

    /// Final method of the builder pattern
    ///
    pub fn build(&self) -> DesiredState {
        DesiredState {
            steps: self.steps.clone(),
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
