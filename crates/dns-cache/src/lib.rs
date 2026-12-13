//! Cache primitives for dns-rs.

mod infra;
mod message;
mod registry;
mod rrset;

pub use infra::{InfraCache, InfraSnapshot};
pub use message::{
    CacheHit, CacheHitMeta, CacheStats, MessageCache, WireRequest, patch_question, patch_wire,
    response_ttl, wire_has_opt,
};
pub use registry::{
    CoalesceStats, LeaderGuard, LeaderOutcome, QueryKey, QueryRegistry, RegistryEntry,
};
pub use rrset::{CachedRrset, Credibility, RrsetCache};
