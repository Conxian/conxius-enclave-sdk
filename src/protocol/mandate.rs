//! Deterministic mandate TTL for the value-bearing signing boundary.
//!
//! A mandate authorizes an agentic commerce (x402/MCP) or settlement action for
//! a hard, dual-clock time-to-live: both a Bitcoin anchor height and a unix
//! expiry (evaluated via median-time-past). Equality with expiry is expired —
//! there is no grace window. Delegation may only narrow scope and shorten TTL.
//!
//! This is the enclave-native counterpart of `conxian_core::jubilee::mandate`;
//! it is reimplemented here because `conxius-enclave-sdk` is a dependency of
//! `lib-conxian-core` (the reverse dependency would be a cycle). The two
//! modules MUST remain behaviourally identical.

use serde::{Deserialize, Serialize};

/// Bitcoin anchor height (monotonic).
pub type Height = u64;
/// Unix seconds, evaluated via Bitcoin median-time-past (not local time).
pub type UnixSeconds = u64;

/// Maximum delegation depth.
pub const MAX_DELEGATION_DEPTH: u8 = 4;

/// The scope a mandate authorizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MandateScope {
    X402Call {
        asset: String,
        max_amount_minor: u64,
        /// Empty = any payee.
        pay_to: Vec<String>,
    },
    McpTool {
        server: String,
        tool: String,
        /// `None` = any resource on the tool.
        resource: Option<String>,
    },
    Settlement {
        rails: Vec<String>,
        max_amount_minor: u64,
        /// Empty = any counterparty.
        counterparties: Vec<String>,
    },
}

/// A scoped, attenuable mandate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mandate {
    pub id: String,
    pub principal: String,
    pub subject: String,
    pub scope: MandateScope,
    pub issued_at: UnixSeconds,
    pub not_before: UnixSeconds,
    pub expires_at_unix: UnixSeconds,
    pub expires_at_height: Height,
    pub nonce: String,
    pub policy_id: String,
    pub parent: Option<String>,
    pub depth: u8,
}

/// Trusted clock for TTL evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandateClock {
    pub height: Height,
    pub median_time_past: UnixSeconds,
}

/// TTL / delegation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MandateError {
    /// Both expiry fields are mandatory and non-zero.
    Malformed,
    /// `now >= effective_expiry`.
    Expired,
    /// `now < not_before`.
    NotYetValid,
    /// A child outlives its parent.
    OutlivesParent,
    /// A child widens the parent's scope.
    WidensScope,
    /// Delegation exceeds the maximum depth or skips a level.
    TooDeep,
    /// The delegating principal differs from the parent principal.
    PrincipalMismatch,
}

impl std::fmt::Display for MandateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => write!(f, "malformed mandate"),
            Self::Expired => write!(f, "mandate expired"),
            Self::NotYetValid => write!(f, "mandate not yet valid"),
            Self::OutlivesParent => write!(f, "delegation outlives parent"),
            Self::WidensScope => write!(f, "delegation widens scope"),
            Self::TooDeep => write!(f, "delegation too deep"),
            Self::PrincipalMismatch => write!(f, "principal mismatch"),
        }
    }
}

impl std::error::Error for MandateError {}

/// Strict TTL check. Equality with expiry is expired.
pub fn check_ttl(mandate: &Mandate, clock: &MandateClock) -> Result<(), MandateError> {
    if mandate.expires_at_height == 0 || mandate.expires_at_unix == 0 {
        return Err(MandateError::Malformed);
    }
    if clock.height >= mandate.expires_at_height
        || clock.median_time_past >= mandate.expires_at_unix
    {
        return Err(MandateError::Expired);
    }
    if clock.median_time_past < mandate.not_before {
        return Err(MandateError::NotYetValid);
    }
    Ok(())
}

fn vec_is_subset(child: &[String], parent: &[String]) -> bool {
    if parent.is_empty() {
        return true;
    }
    child.iter().all(|c| parent.contains(c))
}

/// Whether `child` is a subset of `parent` (different variants are never
/// comparable and therefore not a subset).
pub fn scope_is_subset(child: &MandateScope, parent: &MandateScope) -> bool {
    match (child, parent) {
        (
            MandateScope::X402Call {
                asset: ca,
                max_amount_minor: cm,
                pay_to: cp,
            },
            MandateScope::X402Call {
                asset: pa,
                max_amount_minor: pm,
                pay_to: pp,
            },
        ) => ca == pa && cm <= pm && vec_is_subset(cp, pp),
        (
            MandateScope::McpTool {
                server: cs,
                tool: ct,
                resource: cr,
            },
            MandateScope::McpTool {
                server: ps,
                tool: pt,
                resource: pr,
            },
        ) => {
            cs == ps
                && ct == pt
                && match (cr, pr) {
                    (Some(cr), Some(pr)) => cr == pr,
                    (_, None) => true,
                    (None, Some(_)) => false,
                }
        }
        (
            MandateScope::Settlement {
                rails: cr,
                max_amount_minor: cm,
                counterparties: cc,
            },
            MandateScope::Settlement {
                rails: pr,
                max_amount_minor: pm,
                counterparties: pc,
            },
        ) => vec_is_subset(cr, pr) && cm <= pm && vec_is_subset(cc, pc),
        _ => false,
    }
}

/// Validate a delegation (a child against its parent).
pub fn can_delegate(parent: &Mandate, child: &Mandate) -> Result<(), MandateError> {
    if child.expires_at_height > parent.expires_at_height
        || child.expires_at_unix > parent.expires_at_unix
    {
        return Err(MandateError::OutlivesParent);
    }
    if child.depth != parent.depth + 1 || child.depth > MAX_DELEGATION_DEPTH {
        return Err(MandateError::TooDeep);
    }
    if child.principal != parent.principal {
        return Err(MandateError::PrincipalMismatch);
    }
    if !scope_is_subset(&child.scope, &parent.scope) {
        return Err(MandateError::WidensScope);
    }
    Ok(())
}

/// A guard that authorizes an operation scope against a mandate at a clock.
///
/// This is the check a signing boundary runs *before* invoking a provider: TTL
/// first, then scope, both fail closed.
pub struct MandateGuard<'a> {
    mandate: &'a Mandate,
    clock: &'a MandateClock,
}

impl<'a> MandateGuard<'a> {
    pub fn new(mandate: &'a Mandate, clock: &'a MandateClock) -> Self {
        Self { mandate, clock }
    }

    pub fn authorize(&self, requested: &MandateScope) -> Result<(), MandateError> {
        check_ttl(self.mandate, self.clock)?;
        if !scope_is_subset(requested, &self.mandate.scope) {
            return Err(MandateError::WidensScope);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Mandate {
        Mandate {
            id: "root".into(),
            principal: "alice".into(),
            subject: "agent-1".into(),
            scope: MandateScope::Settlement {
                rails: vec!["ISO20022".into(), "PAPSS".into()],
                max_amount_minor: 100_000,
                counterparties: vec!["BIC-A".into(), "BIC-B".into()],
            },
            issued_at: 1000,
            not_before: 1000,
            expires_at_unix: 10_000,
            expires_at_height: 900_000,
            nonce: "n1".into(),
            policy_id: "pol-1".into(),
            parent: None,
            depth: 0,
        }
    }

    fn clock(h: Height, mtp: UnixSeconds) -> MandateClock {
        MandateClock {
            height: h,
            median_time_past: mtp,
        }
    }

    #[test]
    fn one_before_expiry_is_valid() {
        assert_eq!(check_ttl(&base(), &clock(899_999, 9_999)), Ok(()));
    }

    #[test]
    fn equality_is_expired() {
        let m = base();
        assert_eq!(
            check_ttl(&m, &clock(900_000, 9_999)),
            Err(MandateError::Expired)
        );
        assert_eq!(
            check_ttl(&m, &clock(899_999, 10_000)),
            Err(MandateError::Expired)
        );
    }

    #[test]
    fn zero_expiry_is_malformed() {
        let mut m = base();
        m.expires_at_height = 0;
        assert_eq!(check_ttl(&m, &clock(1, 1)), Err(MandateError::Malformed));
    }

    #[test]
    fn not_yet_valid() {
        assert_eq!(
            check_ttl(&base(), &clock(500_000, 999)),
            Err(MandateError::NotYetValid)
        );
    }

    #[test]
    fn child_cannot_outlive_parent() {
        let parent = base();
        let mut child = base();
        child.id = "child".into();
        child.depth = 1;
        child.parent = Some(parent.id.clone());
        child.expires_at_height = parent.expires_at_height + 1;
        assert_eq!(
            can_delegate(&parent, &child),
            Err(MandateError::OutlivesParent)
        );
    }

    #[test]
    fn child_cannot_widen_scope() {
        let parent = base();
        let mut child = base();
        child.id = "child".into();
        child.depth = 1;
        child.parent = Some(parent.id.clone());
        child.scope = MandateScope::Settlement {
            rails: vec!["ISO20022".into(), "PAPSS".into(), "SPFS".into()],
            max_amount_minor: 100_000,
            counterparties: vec!["BIC-A".into(), "BIC-B".into()],
        };
        assert_eq!(
            can_delegate(&parent, &child),
            Err(MandateError::WidensScope)
        );
    }

    #[test]
    fn guard_authorizes_narrower_scope() {
        let m = base();
        let c = clock(899_999, 9_999);
        let guard = MandateGuard::new(&m, &c);
        let requested = MandateScope::Settlement {
            rails: vec!["ISO20022".into()],
            max_amount_minor: 50_000,
            counterparties: vec!["BIC-A".into()],
        };
        assert_eq!(guard.authorize(&requested), Ok(()));
    }

    #[test]
    fn guard_rejects_expired_mandate() {
        let m = base();
        let c = clock(900_000, 9_999);
        let guard = MandateGuard::new(&m, &c);
        let requested = MandateScope::Settlement {
            rails: vec!["ISO20022".into()],
            max_amount_minor: 50_000,
            counterparties: vec!["BIC-A".into()],
        };
        assert_eq!(guard.authorize(&requested), Err(MandateError::Expired));
    }

    #[test]
    fn guard_rejects_widened_scope() {
        let m = base();
        let c = clock(899_999, 9_999);
        let guard = MandateGuard::new(&m, &c);
        let requested = MandateScope::Settlement {
            rails: vec!["ISO20022".into(), "SPFS".into()],
            max_amount_minor: 50_000,
            counterparties: vec!["BIC-A".into()],
        };
        assert_eq!(guard.authorize(&requested), Err(MandateError::WidensScope));
    }
}
