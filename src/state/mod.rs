//! State management module
//!
//! This module provides the core state management functionality for Regent SDK.
//! It includes types and traits for defining desired states, assessing compliance,
//! and performing remediation.
//!
//! ## Architecture
//!
//! The state management system is built around several key concepts:
//!
//! - **[`DesiredState`]**: The root container for infrastructure definitions
//! - **[`attribute::Attribute`]**: Individual resource definitions (packages, services, files, etc.)
//! - **[`attribute::AttributeDetail`]**: Enum of all supported resource types
//! - **[`compliance`]**: Types for compliance assessment and status reporting
//!
//! ## Quick Start
//!
//! ```no_run
//! use regent_sdk::state::{DesiredState, Attribute};
//! use regent_sdk::attribute::system::service::{ServiceDesiredState, ServiceDesiredState};
//! use regent_sdk::Become;
//!
//! // Create a service attribute
//! let nginx_service = ServiceDesiredState::builder("nginx")
//!     .with_state(ServiceDesiredState::Started)
//!     .with_enabled(true)
//!     .build()
//!     .unwrap();
//!
//! // Create desired state with the attribute
//! let desired_state = DesiredState::new()
//!     .with_attribute(Attribute::service(
//!         nginx_service,
//!         Become::Sudo,
//!         Some("Ensure nginx is running".to_string()),
//!     ))
//!     .build();
//! ```

pub mod action;
pub mod attribute;
pub mod compliance;
pub mod desired_state;

use crate::{error::RegentError, hosts::facts::HostFacts};
pub use desired_state::DesiredState;

/// Trait for types that can validate themselves.
///
/// This trait is used throughout the SDK to ensure that configurations
/// are valid before they are used.
pub trait Check {
    /// Validate this item.
    ///
    fn check(&self) -> Result<(), RegentError>;

    /// If host facts are known, checks whether this attribute is compatible with the host or not.
    ///
    fn check_host_compatibility(&self, managed_host_facts: &HostFacts) -> Result<(), RegentError>;
}
