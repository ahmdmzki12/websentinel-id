pub mod broker;
pub mod config;
pub mod fusion;
pub mod hackathon;
pub mod normalize;
pub mod state_machine;
pub mod types;

pub use broker::{JobMessage, QueueStats, StateBroker};
pub use config::AppConfig;
pub use fusion::{FusionDecision, fuse};
pub use hackathon::*;
pub use normalize::{
    AllowlistEntry, AllowlistMatchKind, CanonicalUrl, canonicalize_url, detect_institution_kind,
    has_non_root_path, institution_label, mask_identifier, matches_allowlist,
};
pub use state_machine::{
    can_transition_domain, can_transition_report, compute_review_priority, next_recheck_schedule,
};
pub use types::*;
