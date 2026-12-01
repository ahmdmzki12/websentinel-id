use crate::types::{DomainStatus, ReportStatus};
use chrono::{DateTime, Duration, Utc};

/// Guard domain status transitions according to §6.2 state machine.
pub fn can_transition_domain(from: DomainStatus, to: DomainStatus) -> bool {
    use DomainStatus::*;
    if from == to {
        return true;
    }
    matches!(
        (from, to),
        (Discovered, Queued)
            | (Queued, Fetching)
            | (Fetching, Analyzing)
            | (Fetching, Queued)
            | (Fetching, FetchFailed)
            | (FetchFailed, Queued)
            | (Analyzing, Dismissed)
            | (Analyzing, LowRisk)
            | (Analyzing, PendingReview)
            | (LowRisk, PendingReview)
            | (LowRisk, Dismissed)
            | (Dismissed, Queued)
            | (PendingReview, Confirmed)
            | (PendingReview, Rejected)
            | (PendingReview, Queued)
            | (Rejected, PendingReview)
            | (Confirmed, Reported)
            | (Confirmed, Rejected)
            | (Confirmed, Queued)
            | (Reported, Resolved)
            | (Reported, Queued)
    )
}

/// Guard report status transitions according to §9.
pub fn can_transition_report(from: ReportStatus, to: ReportStatus) -> bool {
    use ReportStatus::*;
    matches!(
        (from, to),
        (Draft, Ready)
            | (Ready, Draft)
            | (Ready, Submitted)
            | (Submitted, Acknowledged)
            | (Submitted, Rejected)
            | (Submitted, Closed)
            | (Acknowledged, Actioned)
            | (Acknowledged, Rejected)
            | (Acknowledged, Closed)
            | (Actioned, Closed)
            | (Rejected, Closed)
    )
}

/// Review queue priority per FR-5.1:
/// `final_score + 5 * min(sources_count - 1, 3) + (5 if cluster_size > 1 else 0)`
pub fn compute_review_priority(final_score: i16, sources_count: i16, cluster_size: i64) -> i32 {
    let base = i32::from(final_score.clamp(0, 100));
    let corroboration = (i32::from(sources_count).saturating_sub(1)).clamp(0, 3) * 5;
    let cluster_bonus = if cluster_size > 1 { 5 } else { 0 };
    base + corroboration + cluster_bonus
}

/// Next recheck timestamp per FR-9.1:
/// - confirmed/reported: +6h, +24h, +72h, then weekly up to 8 weeks
/// - low_risk: once at +7d
pub fn next_recheck_schedule(
    status: DomainStatus,
    checks_done: usize,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    match status {
        DomainStatus::Confirmed | DomainStatus::Reported => match checks_done {
            0 => Some(now + Duration::hours(6)),
            1 => Some(now + Duration::hours(24)),
            2 => Some(now + Duration::hours(72)),
            n if n < 11 => Some(now + Duration::days(7)),
            _ => None,
        },
        DomainStatus::LowRisk => {
            if checks_done == 0 {
                Some(now + Duration::days(7))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_transitions_enforce_state_machine() {
        assert!(can_transition_domain(
            DomainStatus::Discovered,
            DomainStatus::Queued
        ));
        assert!(can_transition_domain(
            DomainStatus::PendingReview,
            DomainStatus::Confirmed
        ));
        assert!(can_transition_domain(
            DomainStatus::Confirmed,
            DomainStatus::Reported
        ));
        assert!(!can_transition_domain(
            DomainStatus::Discovered,
            DomainStatus::Reported
        ));
        assert!(!can_transition_domain(
            DomainStatus::Resolved,
            DomainStatus::Confirmed
        ));
    }

    #[test]
    fn report_transitions_enforce_lifecycle() {
        assert!(can_transition_report(
            ReportStatus::Draft,
            ReportStatus::Ready
        ));
        assert!(can_transition_report(
            ReportStatus::Ready,
            ReportStatus::Submitted
        ));
        assert!(!can_transition_report(
            ReportStatus::Draft,
            ReportStatus::Submitted
        ));
        assert!(!can_transition_report(
            ReportStatus::Closed,
            ReportStatus::Draft
        ));
    }

    #[test]
    fn priority_formula_matches_fr51() {
        assert_eq!(compute_review_priority(80, 1, 1), 80);
        assert_eq!(compute_review_priority(80, 3, 1), 90);
        assert_eq!(compute_review_priority(80, 10, 4), 100);
    }
}
