//! A group of probes and the rule saying how many must succeed: `AnyOf`,
//! `AllOf`, or `MinSuccess` with `Of`. As an attribute, `ProbeCheck`:
//!
//! ```yaml
//! Attributes:
//!   - Name: myapp answers on one database at least
//!     Detail: !ProbeCheck
//!       AnyOf:                  # or AllOf: [..], or MinSuccess: 2 with Of: [..]
//!         - !Http { Url: 'http://localhost/myapp/api/ping?db=sales', Status: [200] }
//!         - !Http { Url: 'http://localhost/myapp/api/ping?db=stock', Status: [200] }
//!       Timeout: 10s            # each probe's, unless it sets its own
//! ```
//!
//! Like the single-probe checks ([`check`](super::check)), a `ProbeCheck`
//! has no built-in remediation.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::{AssessCompliance, RetryDelay, Timeout};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::probe::{
    DEFAULT_PROBE_TIMEOUT, PROBE_MARGIN, Probe, ProbeOutcome, ProbeRule, longest_timeout,
    run_probes,
};
use crate::state::attribute::{Become, Transport};
use crate::state::compliance::AttributeComplianceAssessment;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProbeGroup {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) any_of: Vec<Probe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) all_of: Vec<Probe>,
    /// How many probes of `Of` must succeed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) min_success: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) of: Vec<Probe>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub(crate) timeout: Option<Duration>,
}

impl ProbeGroup {
    pub(crate) fn new() -> Self {
        Self {
            any_of: Vec::new(),
            all_of: Vec::new(),
            min_success: None,
            of: Vec::new(),
            timeout: None,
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

    /// `what` names the group in errors (`Liveness`, `ProbeCheck`).
    pub(crate) fn group(&self, what: &str) -> Result<(ProbeRule, &[Probe]), RegentError> {
        let refuse = |why: &str| Err(RegentError::AttributeError(format!("{what}: {why}")));
        match (
            self.any_of.is_empty(),
            self.all_of.is_empty(),
            self.of.is_empty(),
            self.min_success,
        ) {
            (false, true, true, None) => Ok((ProbeRule::AnyOf, &self.any_of)),
            (true, false, true, None) => Ok((ProbeRule::AllOf, &self.all_of)),
            (true, true, false, Some(n)) if n >= 1 && n <= self.of.len() => {
                Ok((ProbeRule::MinSuccess(n), &self.of))
            }
            (true, true, false, Some(_)) => {
                refuse("MinSuccess must be between 1 and the number of probes in Of")
            }
            (true, true, false, None) => refuse("Of needs MinSuccess"),
            (true, true, true, _) => refuse("no probe: give AnyOf, AllOf, or MinSuccess with Of"),
            _ => refuse("give only one of AnyOf, AllOf, or MinSuccess with Of"),
        }
    }

    pub(crate) fn check_as(&self, what: &str) -> Result<(), RegentError> {
        if self.timeout.is_some_and(|t| t.is_zero()) {
            return Err(RegentError::AttributeError(format!(
                "{what}: Timeout must be above zero"
            )));
        }
        let (_rule, probes) = self.group(what)?;
        probes.iter().try_for_each(Probe::check)
    }

    pub(crate) fn check_host_compatibility_as(
        &self,
        what: &str,
        host_facts: &HostFacts,
    ) -> Result<(), RegentError> {
        let (_rule, probes) = self.group(what)?;
        probes
            .iter()
            .try_for_each(|probe| probe.check_host_compatibility(host_facts))
    }

    /// Whether it runs commands of the user, which may change the host.
    pub(crate) fn runs_commands(&self) -> bool {
        [&self.any_of, &self.all_of, &self.of]
            .into_iter()
            .flatten()
            .any(|probe| matches!(probe, Probe::Command(_)))
    }

    /// The longest a probing may take, for the attribute's own timeout.
    pub fn longest_wait(&self) -> Duration {
        match self.group("") {
            Ok((_rule, probes)) => {
                longest_timeout(probes, self.timeout.unwrap_or(DEFAULT_PROBE_TIMEOUT))
            }
            Err(_) => Duration::ZERO,
        }
    }

    pub(crate) async fn probe_as<Handler: Transport>(
        &self,
        what: &str,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        secrets: &Option<SecretProvidersPool>,
    ) -> Result<ProbeOutcome, RegentError> {
        let (rule, probes) = self.group(what)?;
        let results = run_probes(
            probes,
            self.timeout.unwrap_or(DEFAULT_PROBE_TIMEOUT),
            transport,
            host_facts,
            r#become,
            secrets,
        )
        .await?;
        Ok(ProbeOutcome { rule, results })
    }
}

const PROBE_CHECK: &str = "ProbeCheck";

impl Timeout for ProbeGroup {
    fn default_timeout(&self) -> Duration {
        self.longest_wait() + PROBE_MARGIN
    }
}

impl RetryDelay for ProbeGroup {}

impl Check for ProbeGroup {
    fn check(&self) -> Result<(), RegentError> {
        self.check_as(PROBE_CHECK)
    }

    fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
        self.check_host_compatibility_as(PROBE_CHECK, host_facts)
    }
}

impl<Handler: Transport> AssessCompliance<Handler> for ProbeGroup {
    async fn assess_compliance(
        &self,
        transport: &mut Handler,
        host_facts: &Option<HostFacts>,
        r#become: &Become,
        optional_secret_provider: &Option<SecretProvidersPool>,
    ) -> Result<AttributeComplianceAssessment, RegentError> {
        let outcome = self
            .probe_as(
                PROBE_CHECK,
                transport,
                host_facts,
                r#become,
                optional_secret_provider,
            )
            .await?;
        if outcome.holds() {
            Ok(AttributeComplianceAssessment::Compliant)
        } else {
            Ok(AttributeComplianceAssessment::NonCompliantFatal(
                outcome.summary(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::attribute::probe::{HttpProbe, TcpProbe};

    #[test]
    fn yaml_form() {
        let group: ProbeGroup = yaml_serde::from_str(
            "AnyOf:\n  - !Http { Url: 'http://localhost/a', Status: [200] }\n  - !Tcp { Port: 80, Timeout: 3s }\nTimeout: 10s\n",
        )
        .unwrap();
        assert_eq!(
            group,
            ProbeGroup::any_of(vec![
                Probe::Http(HttpProbe::new("http://localhost/a").with_status(&[200])),
                Probe::Tcp(TcpProbe::new("localhost", 80).with_timeout(Duration::from_secs(3))),
            ])
            .with_timeout(Duration::from_secs(10))
        );
        assert!(Check::check(&group).is_ok());
        assert_eq!(group.default_timeout(), Duration::from_secs(20));
        assert!(yaml_serde::from_str::<ProbeGroup>("AnyOf: []\nOnFailure: Restart\n").is_err());
    }

    #[test]
    fn one_group_exactly() {
        let tcp = || Probe::Tcp(TcpProbe::new("localhost", 80));
        assert!(Check::check(&ProbeGroup::new()).is_err());
        assert!(Check::check(&ProbeGroup::min_success(2, vec![tcp(), tcp()])).is_ok());
        assert!(Check::check(&ProbeGroup::min_success(3, vec![tcp(), tcp()])).is_err());
        assert!(Check::check(&ProbeGroup::min_success(0, vec![tcp()])).is_err());
        let both = ProbeGroup {
            all_of: vec![tcp()],
            ..ProbeGroup::any_of(vec![tcp()])
        };
        assert!(
            Check::check(&both)
                .unwrap_err()
                .to_string()
                .contains("ProbeCheck")
        );
        let of_alone = ProbeGroup {
            of: vec![tcp()],
            ..ProbeGroup::new()
        };
        assert!(Check::check(&of_alone).is_err());
    }
}
