//! `Liveness`: a restartable resource is in its desired state but does not
//! answer (like Kubernetes' `livenessProbe`, monit's `if failed … then
//! restart`).
//!
//! ```yaml
//! Liveness:
//!   AnyOf:                      # or AllOf: [..], or MinSuccess: 2 with Of: [..]
//!     - !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200] }
//!     - !Http { Url: 'http://localhost/myapp/api/ping?db=stock', Status: [200] }
//!   Timeout: 10s                # each probe's, unless it sets its own
//!   OnFailure: Restart          # the default; Recycle (IIS pools) or !Runbook { Name: .., Inputs: {..} }
//! ```
//!
//! The probes run in parallel, only when the resource is otherwise
//! compliant (a stopped service is started first; the re-check then probes
//! it). Use the attribute's `Retries` / `Delay` to give a restarted
//! application time to answer.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::runbook::{RunbookCall, RunbookOperation};
use crate::secrets::SecretProvidersPool;
use crate::state::attribute::probe::group::ProbeGroup;
use crate::state::attribute::probe::{Probe, ProbeOutcome};
use crate::state::attribute::{Become, Remediation, Transport};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum OnFailure {
    #[default]
    Restart,
    /// Recycle an IIS application pool.
    Recycle,
    /// Run a runbook (e.g. take a memory dump, then recycle); the
    /// attribute's other remediations stay built-in.
    Runbook(RunbookCall),
}

impl OnFailure {
    /// The runbook remediation of a failed probing; the attribute's name is
    /// set by [`Attribute::assess`](crate::state::attribute::Attribute::assess).
    pub(crate) fn runbook(&self, probes: String) -> Option<Remediation> {
        match self {
            OnFailure::Runbook(call) => Some(Remediation::Runbook(RunbookOperation {
                runbook: call.name.clone(),
                inputs: call.inputs.clone(),
                attribute: String::new(),
                check_output: Some(probes),
            })),
            OnFailure::Restart | OnFailure::Recycle => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Liveness {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    any_of: Vec<Probe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    all_of: Vec<Probe>,
    /// How many probes of `Of` must succeed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_success: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    of: Vec<Probe>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    timeout: Option<Duration>,
    #[serde(default, skip_serializing_if = "is_restart")]
    on_failure: OnFailure,
}

fn is_restart(on_failure: &OnFailure) -> bool {
    *on_failure == OnFailure::Restart
}

impl Liveness {
    fn new() -> Self {
        Self {
            any_of: Vec::new(),
            all_of: Vec::new(),
            min_success: None,
            of: Vec::new(),
            timeout: None,
            on_failure: OnFailure::Restart,
        }
    }

    pub fn any_of(probes: Vec<Probe>) -> Self {
        Self {
            any_of: probes,
            ..Self::new()
        }
    }

    pub fn all_of(probes: Vec<Probe>) -> Self {
        Self {
            all_of: probes,
            ..Self::new()
        }
    }

    pub fn min_success(n: usize, probes: Vec<Probe>) -> Self {
        Self {
            min_success: Some(n),
            of: probes,
            ..Self::new()
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_on_failure(mut self, on_failure: OnFailure) -> Self {
        self.on_failure = on_failure;
        self
    }

    pub fn on_failure(&self) -> &OnFailure {
        &self.on_failure
    }

    fn as_group(&self) -> ProbeGroup {
        ProbeGroup {
            any_of: self.any_of.clone(),
            all_of: self.all_of.clone(),
            min_success: self.min_success,
            of: self.of.clone(),
            timeout: self.timeout,
        }
    }

    pub(crate) fn runs_commands(&self) -> bool {
        self.as_group().runs_commands()
    }

    pub fn check(&self) -> Result<(), RegentError> {
        self.as_group().check_as(LIVENESS)
    }

    pub fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        self.as_group()
            .check_host_compatibility_as(LIVENESS, host_facts)
    }

    /// The longest a probing may take, for the attribute's own timeout.
    pub fn longest_wait(&self) -> Duration {
        self.as_group().longest_wait()
    }

    pub async fn probe<Handler: Transport>(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        secrets: &Option<SecretProvidersPool>,
    ) -> Result<ProbeOutcome, RegentError> {
        self.as_group()
            .probe_as(LIVENESS, transport, host_facts, r#become, secrets)
            .await
    }
}

const LIVENESS: &str = "Liveness";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::attribute::probe::{HttpProbe, TcpProbe};

    #[test]
    fn yaml_form() {
        let liveness: Liveness = yaml_serde::from_str(
            "AnyOf:\n  - !Http { Url: 'http://localhost/a', Status: [200] }\n  - !Tcp { Port: 80 }\nTimeout: 10s\n",
        )
        .unwrap();
        assert_eq!(
            liveness,
            Liveness::any_of(vec![
                Probe::Http(HttpProbe::new("http://localhost/a").with_status(&[200])),
                Probe::Tcp(TcpProbe::new("localhost", 80)),
            ])
            .with_timeout(Duration::from_secs(10))
        );
        assert!(liveness.check().is_ok());
        assert_eq!(liveness.longest_wait(), Duration::from_secs(10));
        assert!(
            !yaml_serde::to_string(&liveness)
                .unwrap()
                .contains("OnFailure")
        );
        assert!(yaml_serde::from_str::<Liveness>("AnyOf: []\nOnFail: Restart\n").is_err());
        let recycle: Liveness =
            yaml_serde::from_str("AnyOf: [!Tcp { Port: 80 }]\nOnFailure: Recycle\n").unwrap();
        assert_eq!(*recycle.on_failure(), OnFailure::Recycle);
        let runbook: Liveness = yaml_serde::from_str(
            "AnyOf: [!Tcp { Port: 80 }]\nOnFailure: !Runbook { Name: dump-then-recycle, Inputs: { pool: MyAppPool } }\n",
        )
        .unwrap();
        let OnFailure::Runbook(call) = runbook.on_failure() else {
            panic!("{runbook:?}");
        };
        assert_eq!(call.name, "dump-then-recycle");
        let Some(Remediation::Runbook(operation)) = runbook.on_failure().runbook("0 of 1".into())
        else {
            panic!("no runbook remediation");
        };
        assert_eq!(operation.check_output.as_deref(), Some("0 of 1"));
    }

    #[test]
    fn one_group_exactly() {
        let tcp = || Probe::Tcp(TcpProbe::new("localhost", 80));
        assert!(Liveness::new().check().is_err());
        assert!(Liveness::min_success(2, vec![tcp(), tcp()]).check().is_ok());
        assert!(
            Liveness::min_success(3, vec![tcp(), tcp()])
                .check()
                .is_err()
        );
        assert!(Liveness::min_success(0, vec![tcp()]).check().is_err());
        let both = Liveness {
            all_of: vec![tcp()],
            ..Liveness::any_of(vec![tcp()])
        };
        assert!(both.check().is_err());
        let of_alone = Liveness {
            of: vec![tcp()],
            ..Liveness::new()
        };
        assert!(of_alone.check().is_err());
    }
}
