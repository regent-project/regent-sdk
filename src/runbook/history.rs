//! Remediation limit (D63): consecutive failed remediations per attribute.
//!
//! The SDK keeps nothing between runs: the caller gives the counts to an
//! Apply ([`ManagedHost::set_remediation_history`](crate::ManagedHost::set_remediation_history))
//! and gets the updated ones back in its status
//! ([`ManagedHostStatus::remediation_history`](crate::state::compliance::ManagedHostStatus::remediation_history)).
//! An attribute is counted under its `Name`, else `#<position>`.
//!
//! - A failed remediation (it failed, or the re-check is still not
//!   compliant) adds one; a compliant assessment or re-check clears it.
//! - At `RemediationLimit` failures (default 3, `0` = no limit) the Apply
//!   assesses the attribute but does not remediate it: it stays
//!   non-compliant with [`LimitReached`], and later attributes still run.
//! - Assess runs neither read nor change the counts.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Default `RemediationLimit` of an attribute.
pub const DEFAULT_REMEDIATION_LIMIT: u32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RemediationHistory {
    attributes: BTreeMap<String, RemediationCount>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemediationCount {
    pub failures: u32,
    /// When the first of these failures happened.
    pub since: DateTime<Utc>,
}

/// An attribute left non-compliant because its remediation failed `failures`
/// times in a row (limit `limit`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LimitReached {
    pub limit: u32,
    pub failures: u32,
    pub since: DateTime<Utc>,
}

impl RemediationHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.attributes.is_empty()
    }

    pub fn get(&self, attribute: &str) -> Option<&RemediationCount> {
        self.attributes.get(attribute)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &RemediationCount)> {
        self.attributes.iter()
    }

    /// Set a count (e.g. read back from storage).
    pub fn insert(&mut self, attribute: &str, count: RemediationCount) {
        self.attributes.insert(attribute.to_string(), count);
    }

    /// Forget an attribute's failures (a manual reset).
    pub fn reset(&mut self, attribute: &str) {
        self.attributes.remove(attribute);
    }

    pub fn failed(&mut self, attribute: &str, at: DateTime<Utc>) {
        self.attributes
            .entry(attribute.to_string())
            .and_modify(|count| count.failures += 1)
            .or_insert(RemediationCount {
                failures: 1,
                since: at,
            });
    }

    /// `Some` when the attribute may no longer be remediated.
    pub fn limited(&self, attribute: &str, limit: u32) -> Option<LimitReached> {
        let count = self.attributes.get(attribute)?;
        (limit > 0 && count.failures >= limit).then_some(LimitReached {
            limit,
            failures: count.failures,
            since: count.since,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_until_the_limit() {
        let mut history = RemediationHistory::new();
        let first = Utc::now();
        for _ in 0..3 {
            assert_eq!(history.limited("app", 3), None);
            history.failed("app", Utc::now());
        }
        let reached = history.limited("app", 3).unwrap();
        assert_eq!((reached.limit, reached.failures), (3, 3));
        assert!(reached.since >= first);
        assert_eq!(history.limited("app", 0), None);
        history.reset("app");
        assert!(history.is_empty());
    }

    #[test]
    fn serde_form() {
        let mut history = RemediationHistory::new();
        history.failed("app", Utc::now());
        let json = serde_json::to_string(&history).unwrap();
        assert_eq!(
            serde_json::from_str::<RemediationHistory>(&json).unwrap(),
            history
        );
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/runbook__history.rs"]
mod proto_conv;
