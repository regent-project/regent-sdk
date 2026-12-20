//! Check attributes: `HttpCheck`, `TcpCheck`, `CommandCheck`
//!
//! A [probe](super) as an attribute: compliant when the probe succeeds. A
//! check has **no built-in remediation**: an Apply leaves a failing check
//! non-compliant (the host ends `NonCompliant`, not `Failed`: nothing could
//! be done), unless the attribute names a runbook to remediate it.
//!
//! ```yaml
//! Attributes:
//!   - Name: myapp answers
//!     Detail: !HttpCheck { Url: 'http://localhost/myapp/health', Status: [200] }
//!   - Name: postgres listens
//!     Detail: !TcpCheck { Port: 5432, Timeout: 3s }
//!   - Name: schema migrated
//!     Detail: !CommandCheck { Cmd: '/opt/app/bin/migrate --status | grep -q up-to-date' }
//! ```

use std::time::Duration;

use crate::error::RegentError;
use crate::hosts::facts::HostFacts;
use crate::hosts::managed_host::{AssessCompliance, RetryDelay, Timeout};
use crate::secrets::SecretProvidersPool;
use crate::state::Check;
use crate::state::attribute::probe::{
    CommandProbe, DEFAULT_PROBE_TIMEOUT, HttpProbe, PROBE_MARGIN, Probe, TcpProbe, run_probes,
};
use crate::state::attribute::{Become, Transport};
use crate::state::compliance::AttributeComplianceAssessment;

async fn assess_probe<Handler: Transport>(
    probe: Probe,
    transport: &mut Handler,
    host_facts: &Option<HostFacts>,
    r#become: &Become,
    secrets: &Option<SecretProvidersPool>,
) -> Result<AttributeComplianceAssessment, RegentError> {
    let results = run_probes(
        std::slice::from_ref(&probe),
        DEFAULT_PROBE_TIMEOUT,
        transport,
        host_facts,
        r#become,
        secrets,
    )
    .await?;
    match results.into_iter().next() {
        Some(result) if result.success => Ok(AttributeComplianceAssessment::Compliant),
        Some(result) => Ok(AttributeComplianceAssessment::NonCompliantFatal(
            result.to_string(),
        )),
        None => Err(RegentError::InternalLogicError(
            "a probe gave no result".to_string(),
        )),
    }
}

macro_rules! check_attribute {
    ($probe:ty, $variant:ident) => {
        impl Timeout for $probe {
            fn default_timeout(&self) -> Duration {
                Probe::$variant(self.clone())
                    .timeout()
                    .unwrap_or(DEFAULT_PROBE_TIMEOUT)
                    + PROBE_MARGIN
            }
        }

        impl RetryDelay for $probe {}

        impl Check for $probe {
            fn check(&self) -> Result<(), RegentError> {
                Probe::$variant(self.clone()).check()
            }

            fn check_host_compatibility(&self, host_facts: &HostFacts) -> Result<(), RegentError> {
                Probe::$variant(self.clone()).check_host_compatibility(host_facts)
            }
        }

        impl<Handler: Transport> AssessCompliance<Handler> for $probe {
            async fn assess_compliance(
                &self,
                transport: &mut Handler,
                host_facts: &Option<HostFacts>,
                r#become: &Become,
                optional_secret_provider: &Option<SecretProvidersPool>,
            ) -> Result<AttributeComplianceAssessment, RegentError> {
                assess_probe(
                    Probe::$variant(self.clone()),
                    transport,
                    host_facts,
                    r#become,
                    optional_secret_provider,
                )
                .await
            }
        }
    };
}

check_attribute!(HttpProbe, Http);
check_attribute!(TcpProbe, Tcp);
check_attribute!(CommandProbe, Command);
