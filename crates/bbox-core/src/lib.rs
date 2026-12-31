// SPDX-License-Identifier: Apache-2.0
//! BLACKBOX core domain types, hash chain, SQLite WAL ledger and pricing.
//!
//! This crate has no dependency on any other workspace crate.

pub mod error;
pub mod hash;
pub mod home;
pub mod ledger;
pub mod pricing;
pub mod types;

pub use error::{CoreError, Result};
pub use hash::{
    chain_event_hash, gen_id, genesis_hash, now_ms, sha256_file, sha256_hex, short_hash,
    GENESIS_HASH,
};
pub use home::{bbox_home, blobs_dir, ensure_home, ledger_path, rewound_dir, sessions_dir};
pub use ledger::{Ledger, SessionStats};
pub use pricing::{PricingEntry, PricingTable};
pub use types::{
    Approval, ApprovalKind, ChainStatus, CostBreakdown, EventRecord, FileSnapshot, FileVersion,
    NewApproval, NewEvent, PolicyAction, Session, SessionId, UsageSource,
    MAX_APPROVAL_RESPONSE_BYTES, SCHEMA_VERSION, VERSION,
};
