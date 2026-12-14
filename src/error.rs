//! Error types for Regent SDK
//!
//! This module provides comprehensive error handling for all operations
//! within the Regent SDK. All errors implement `std::error::Error` and
//! provide detailed context for troubleshooting.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The primary error type for Regent SDK operations.
///
/// All operations in Regent SDK return this error type, which provides
/// detailed information about what went wrong during execution.
///
/// # Error Variants
///
/// - `FailureToFindGroupContent`: Could not locate group information
/// - `FailureToParseContent`: Parsing errors (YAML, JSON, etc.)
/// - `FailureToRunCommand`: Command execution failed
/// - `FailureToEstablishConnection`: Connection to host failed
/// - `FailedInitialization`: Initialization or setup error
/// - `FailedTcpBinding`: TCP binding failed
/// - `FailedTaskDryRun`: Dry run of a task failed
/// - `FailedDryRunEvaluation`: Evaluation during dry run failed
/// - `FailedToApplyDesiredState`: Could not apply the desired state
/// - `FailedToGetSecret`: Secret retrieval failed
/// - `FailureToConsiderContext`: Template context rendering failed
/// - `MissingInitialization`: Required initialization was missing
/// - `GroupNotFound`: Requested group does not exist
/// - `MissingGroupsList`: Groups list was not provided
/// - `WorkFlowNotFollowed`: Required workflow was not followed
/// - `WrongInitialization`: Initialization was incorrect
/// - `AnyOtherError`: Generic error wrapper
/// - `IncoherentDesiredState`: Desired state definition was inconsistent
/// - `InternalLogicError`: Internal library error (please report)
/// - `NotConnectedToHost`: Operation attempted without active connection
/// - `ProblemWithHostConnection`: Connection issue with host
/// - `SecretsIssue`: Problem with secret management
/// - `AttributeError`: Issue with an attribute definition or execution
/// - `TimeOutReached`: Operation timed out
/// - `HostBusy`: The host lock could not be acquired in time (another operation runs on the host)
/// - `HostLockUnavailable`: The host lock could not be taken at all (e.g. `flock` missing)
/// - `EngineUnavailable`: The task's automation engine cannot run here (feature not
///   compiled in, program missing, unsupported version)
/// - `EngineUnsupported`: The engine cannot handle this host (e.g. Ansible over SSHOQ)
/// - `ContentUnavailable`: The engine's content could not be prepared (Git checkout,
///   Ansible collections, Galaxy rules)
/// - `StateNotUnderstood`: A desired state sent to an agent that its regent-sdk
///   cannot decode (newer attribute); the message names the agent's version
/// - `HostUnreachable`: No way to reach the host now (e.g. an agent-based host
///   not connected to its gateway)
///
#[derive(Debug, Error, Clone, Serialize, Deserialize)]
pub enum RegentError {
    #[error("Failure to find group content")]
    FailureToFindGroupContent,

    #[error("Failure to parse content: '{0}'")]
    FailureToParseContent(String),

    #[error("Failure to run command: '{0}'")]
    FailureToRunCommand(String),

    #[error("Failure to establish connection: '{0}'")]
    FailureToEstablishConnection(String),

    #[error("Failed initialization: '{0}'")]
    FailedInitialization(String),

    #[error("Failed TCP binding: '{0}'")]
    FailedTcpBinding(String),

    #[error("Failed task dry run: '{0}'")]
    FailedTaskDryRun(String),

    #[error("Failed dry run evaluation: '{0}'")]
    FailedDryRunEvaluation(String),

    #[error("Failed to apply desired state: '{0}'")]
    FailedToApplyDesiredState(String),

    #[error("Failed to get secret: '{0}'")]
    FailedToGetSecret(String),

    #[error("Failure to consider context: '{0}'")]
    FailureToConsiderContext(String),
    #[error("Missing initialization: '{0}'")]
    MissingInitialization(String),

    #[error("Group not found")]
    GroupNotFound,

    #[error("Missing groups list")]
    MissingGroupsList,

    #[error("Workflow not followed: '{0}'")]
    WorkFlowNotFollowed(String),

    #[error("Wrong initialization: '{0}'")]
    WrongInitialization(String),

    #[error("Any other error: '{0}'")]
    AnyOtherError(String),
    #[error("Incoherent desired state: '{0}'")]
    IncoherentDesiredState(String),

    #[error("Internal logic error: '{0}'")]
    InternalLogicError(String),

    #[error("Not connected to host")]
    NotConnectedToHost,

    #[error("Problem with host connection: '{0}'")]
    ProblemWithHostConnection(String),

    #[error("Secrets issue: '{0}'")]
    SecretsIssue(String),

    #[error("Attribute error: '{0}'")]
    AttributeError(String),

    #[error("TimeOut reached: '{0}'")]
    TimeOutReached(String),

    #[error("Failed to get file: '{0}'")]
    FailedToGetFile(String),

    #[error("Incompatible host: '{0}'")]
    IncompatibleHost(String),

    #[error("Host busy: '{0}'")]
    HostBusy(String),

    #[error("Host lock unavailable: '{0}'")]
    HostLockUnavailable(String),

    #[error("Automation engine unavailable: '{0}'")]
    EngineUnavailable(String),

    #[error("Automation engine unsupported: '{0}'")]
    EngineUnsupported(String),

    #[error("Content unavailable: '{0}'")]
    ContentUnavailable(String),

    #[error("Desired state not understood: '{0}'")]
    StateNotUnderstood(String),

    #[error("Host unreachable: '{0}'")]
    HostUnreachable(String),
}

#[cfg(feature = "proto")]
#[path = "proto/conv/error.rs"]
mod proto_conv;
