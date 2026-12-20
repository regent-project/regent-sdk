//! The embedded engine: regent-sdk's own attributes, run through the SDK's
//! transport (feature `embedded`, on by default).

use super::{AutomationEngine, EngineInfo, EngineKind, EngineSettings, RunContext};
use crate::error::RegentError;
use crate::state::DesiredState;
use crate::state::compliance::ManagedHostStatus;
use crate::task::Mode;

pub(crate) struct Embedded;

impl AutomationEngine for Embedded {
    const KIND: EngineKind = EngineKind::Embedded;
    type State = DesiredState;

    async fn check_available(_settings: &EngineSettings) -> Result<EngineInfo, RegentError> {
        Ok(EngineInfo::embedded())
    }

    async fn run(
        context: &mut RunContext<'_>,
        state: &DesiredState,
        mode: Mode,
    ) -> Result<ManagedHostStatus, RegentError> {
        match mode {
            Mode::Assess => {
                Box::pin(context.host.assess_compliance_locked(
                    state,
                    true,
                    context.cancel,
                    context.run_id,
                ))
                .await
            }
            Mode::Apply => {
                Box::pin(context.host.apply_desired_state_locked(
                    state,
                    context.cancel,
                    context.run_id,
                ))
                .await
            }
        }
    }
}
