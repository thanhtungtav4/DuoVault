//! Pure, non-authorizing CTO-RELAY-02 egress reservation planning.
//! Read the immutable package and owner allowance, never request policy.
//! No SQL, disk reads, device proof, lease reclaim or enabled download route.
//! Actual composition must persist a separate counter and reservation before
//! reading bytes, bind the current destination's proof, and fence old readers.
use duovault_domain::{
    cto_policy::RELAY_STORE_FORWARD_CHUNK_BYTES,
    ids::{AccountId, VaultTransferId},
    invite::UnixSeconds,
    vault_transfer::{
        store_forward_egress_budget, store_forward_reader_lease, store_forward_request_budget,
    },
};
use std::fmt;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReaderBinding {
    pub account: AccountId,
    pub transfer: VaultTransferId,
}
impl fmt::Debug for ReaderBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReaderBinding(..)")
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReaderRequest {
    pub id: Uuid,
    pub object: Uuid,
    pub offset: u64,
    pub len: u64,
}
impl fmt::Debug for ReaderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReaderRequest(..)")
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderState {
    Reserved,
    Completed,
    Aborted,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReaderRecord {
    pub binding: ReaderBinding,
    pub request: ReaderRequest,
    pub fence: Uuid,
    pub created_at: UnixSeconds,
    pub lease_until: UnixSeconds,
    pub state: ReaderState,
}
impl fmt::Debug for ReaderRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReaderRecord(..)")
    }
}
/// Pure inputs that must come from an approved trusted policy source, not
/// a request. This struct is not approval evidence. `None` refuses egress;
/// there is no default cap or lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPolicyInputs {
    pub limit_bytes: u64,
    pub limit_requests: u64,
    pub new_lease_until: UnixSeconds,
}
/// Independently loaded authoritative object length and stored deadline,
/// committed spent bytes, exact historical request and outstanding reader.
/// The SQL adapter separately checks spent equals the durable sum under lock.
pub struct EgressSnapshot {
    pub binding: ReaderBinding,
    pub object: Uuid,
    pub object_bytes: u64,
    pub chunk_bytes: u64,
    pub package_bytes: u64,
    pub part_count: u64,
    pub retention_deadline: UnixSeconds,
    pub used_bytes: u64,
    pub used_requests: u64,
    pub exact: Option<ReaderRecord>,
    pub outstanding: Option<ReaderRecord>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum EgressPlan {
    /// Existing exact request metadata: return status only, NEVER stream bytes
    /// again from this reservation. A new body requires a newly charged ID.
    ExactStatus(ReaderState),
    /// Old reader has an outstanding reservation; no new spend or stream.
    Busy,
    /// Lease expired. This is NOT a reclamation/physical-drain proof. Old IO
    /// must be fenced and settled durably before any new reservation.
    NeedsFence,
    /// Pure proposed CAS target; no authority or committed reservation.
    New {
        used_bytes: u64,
        used_requests: u64,
        record: ReaderRecord,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressError {
    PolicyUnavailable,
    InvalidRange,
    InvalidState,
    Conflict,
    Expired,
    Budget,
}
fn valid_request(r: ReaderRequest) -> bool {
    !r.id.is_nil() && !r.object.is_nil() && r.len > 0 && r.offset.checked_add(r.len).is_some()
}
fn valid_record(
    row: ReaderRecord,
    binding: ReaderBinding,
    spent: u64,
    deadline: UnixSeconds,
    now: UnixSeconds,
) -> bool {
    row.binding == binding
        && valid_request(row.request)
        && !row.fence.is_nil()
        && row.request.len <= spent
        && row.created_at <= now
        && row.created_at < row.lease_until
        && row.lease_until <= deadline
}
/// Plan one request without changing state. Inputs must come from the trusted
/// stored/locked snapshot, not an HTTP caller. No refund on closure; retransmit
/// charges a new reservation. Exact replay returns status before any byte read.
/// # Errors
/// No approved policy, expired session, range/binding/record mismatch, or cap.
pub fn plan_egress(
    snapshot: EgressSnapshot,
    request: ReaderRequest,
    fence: Uuid,
    limits: Option<EgressPolicyInputs>,
    now: UnixSeconds,
) -> Result<EgressPlan, EgressError> {
    let limits = limits.ok_or(EgressError::PolicyUnavailable)?;
    let max_bytes =
        store_forward_egress_budget(snapshot.package_bytes).ok_or(EgressError::InvalidState)?;
    let max_requests =
        store_forward_request_budget(snapshot.part_count).ok_or(EgressError::InvalidState)?;
    // Existing 0043 allowances can be lower; never widen them. An oversized
    // old allowance is intersected with the current domain ceiling.
    let bytes_cap = limits.limit_bytes.min(max_bytes);
    let request_cap = limits.limit_requests.min(max_requests);
    if bytes_cap == 0
        || request_cap == 0
        || snapshot.used_bytes > bytes_cap
        || snapshot.used_requests > request_cap
        || snapshot.object_bytes > snapshot.package_bytes
        || snapshot.chunk_bytes == 0
        || snapshot.chunk_bytes > RELAY_STORE_FORWARD_CHUNK_BYTES
    {
        return Err(EgressError::InvalidState);
    }
    if now >= snapshot.retention_deadline {
        return Err(EgressError::Expired);
    }
    if !valid_request(request)
        || request.object != snapshot.object
        || request.offset >= snapshot.object_bytes
        || !request.offset.is_multiple_of(snapshot.chunk_bytes)
        || request.len
            != snapshot
                .chunk_bytes
                .min(snapshot.object_bytes - request.offset)
    {
        return Err(EgressError::InvalidRange);
    }
    if let Some(out) = snapshot.outstanding
        && (!valid_record(
            out,
            snapshot.binding,
            snapshot.used_bytes,
            snapshot.retention_deadline,
            now,
        ) || out.state != ReaderState::Reserved)
    {
        return Err(EgressError::InvalidState);
    }
    if let Some(exact) = snapshot.exact {
        if !valid_record(
            exact,
            snapshot.binding,
            snapshot.used_bytes,
            snapshot.retention_deadline,
            now,
        ) {
            return Err(EgressError::InvalidState);
        }
        if exact.request != request {
            return Err(EgressError::Conflict);
        }
        if exact.state == ReaderState::Reserved {
            if snapshot.outstanding != Some(exact) {
                return Err(EgressError::InvalidState);
            }
        } else if snapshot
            .outstanding
            .is_some_and(|o| o.request.id == exact.request.id)
        {
            return Err(EgressError::InvalidState);
        }
        return Ok(EgressPlan::ExactStatus(exact.state));
    }
    if let Some(out) = snapshot.outstanding {
        if out.request.id == request.id {
            return Err(EgressError::InvalidState);
        }
        return Ok(if now < out.lease_until {
            EgressPlan::Busy
        } else {
            EgressPlan::NeedsFence
        });
    }
    if fence.is_nil()
        || limits.new_lease_until <= now
        || store_forward_reader_lease(now, snapshot.retention_deadline)
            .is_none_or(|max| limits.new_lease_until > max)
    {
        return Err(EgressError::InvalidState);
    }
    let used = snapshot
        .used_bytes
        .checked_add(request.len)
        .filter(|n| *n <= bytes_cap)
        .ok_or(EgressError::Budget)?;
    let count = snapshot
        .used_requests
        .checked_add(1)
        .filter(|n| *n <= request_cap)
        .ok_or(EgressError::Budget)?;
    Ok(EgressPlan::New {
        used_bytes: used,
        used_requests: count,
        record: ReaderRecord {
            binding: snapshot.binding,
            request,
            fence,
            created_at: now,
            lease_until: limits.new_lease_until,
            state: ReaderState::Reserved,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stamp(n: i64) -> UnixSeconds {
        UnixSeconds::new(n)
    }
    fn snapshot() -> EgressSnapshot {
        EgressSnapshot {
            binding: ReaderBinding {
                account: AccountId::new(),
                transfer: VaultTransferId::new(),
            },
            object: Uuid::new_v4(),
            object_bytes: 100,
            chunk_bytes: 5,
            package_bytes: 100,
            part_count: 20,
            retention_deadline: stamp(30),
            used_bytes: 10,
            used_requests: 2,
            exact: None,
            outstanding: None,
        }
    }
    fn request(s: &EgressSnapshot, len: u64) -> ReaderRequest {
        ReaderRequest {
            id: Uuid::new_v4(),
            object: s.object,
            offset: 0,
            len,
        }
    }
    fn policy() -> Option<EgressPolicyInputs> {
        Some(EgressPolicyInputs {
            limit_bytes: 20,
            limit_requests: 56,
            new_lease_until: stamp(15),
        })
    }
    #[test]
    fn missing_policy_and_exact_budget_boundary() {
        let s = snapshot();
        let req = request(&s, 5);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), None, stamp(10)),
            Err(EgressError::PolicyUnavailable)
        );
        let mut s = snapshot();
        s.used_bytes = 16;
        let req = request(&s, 5);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Err(EgressError::Budget)
        );
        let mut s = snapshot();
        s.used_bytes = 15;
        let req = request(&s, 5);
        assert!(matches!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Ok(EgressPlan::New { used_bytes: 20, .. })
        ));
        let s = snapshot();
        let req = request(&s, 101);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Err(EgressError::InvalidRange)
        );
        let s = snapshot();
        let req = request(&s, 5);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(30)),
            Err(EgressError::Expired)
        );
    }
    #[test]
    fn completed_exact_is_status_and_inconsistent_rows_deny() {
        let mut s = snapshot();
        let req = request(&s, 5);
        s.exact = Some(ReaderRecord {
            binding: s.binding,
            request: req,
            fence: Uuid::new_v4(),
            created_at: stamp(5),
            lease_until: stamp(10),
            state: ReaderState::Completed,
        });
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Ok(EgressPlan::ExactStatus(ReaderState::Completed))
        );
        let mut s = snapshot();
        let req = request(&s, 5);
        s.exact = Some(ReaderRecord {
            binding: s.binding,
            request: req,
            fence: Uuid::new_v4(),
            created_at: stamp(5),
            lease_until: stamp(10),
            state: ReaderState::Reserved,
        });
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Err(EgressError::InvalidState)
        );
        let mut s = snapshot();
        let req = request(&s, 5);
        s.used_bytes = 21;
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Err(EgressError::InvalidState)
        );
    }

    #[test]
    fn exact_status_never_resends_and_expiry_needs_real_fence() {
        let mut s = snapshot();
        let req = request(&s, 5);
        let record = ReaderRecord {
            binding: s.binding,
            request: req,
            fence: Uuid::new_v4(),
            created_at: stamp(5),
            lease_until: stamp(10),
            state: ReaderState::Reserved,
        };
        s.exact = Some(record);
        s.outstanding = Some(record);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Ok(EgressPlan::ExactStatus(ReaderState::Reserved))
        );
        let mut s = snapshot();
        let req = request(&s, 5);
        let record = ReaderRecord {
            binding: s.binding,
            request: request(&s, 5),
            fence: Uuid::new_v4(),
            created_at: stamp(5),
            lease_until: stamp(10),
            state: ReaderState::Reserved,
        };
        s.outstanding = Some(record);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Ok(EgressPlan::NeedsFence)
        );
        let mut s = snapshot();
        let req = request(&s, 5);
        let record = ReaderRecord {
            binding: s.binding,
            request: request(&s, 5),
            fence: Uuid::new_v4(),
            created_at: stamp(5),
            lease_until: stamp(10),
            state: ReaderState::Reserved,
        };
        s.outstanding = Some(record);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(9)),
            Ok(EgressPlan::Busy)
        );
        let mut s = snapshot();
        let req = request(&s, 5);
        s.exact = Some(ReaderRecord {
            binding: s.binding,
            request: ReaderRequest { len: 4, ..req },
            fence: Uuid::new_v4(),
            created_at: stamp(5),
            lease_until: stamp(10),
            state: ReaderState::Completed,
        });
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Err(EgressError::Conflict)
        );
    }
    #[test]
    fn exact_grid_count_and_lease_limits() {
        let mut s = snapshot();
        s.used_requests = 56;
        let req = request(&s, 5);
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), policy(), stamp(10)),
            Err(EgressError::Budget)
        );
        let s = snapshot();
        let bad = ReaderRequest {
            offset: 1,
            ..request(&s, 5)
        };
        assert_eq!(
            plan_egress(s, bad, Uuid::new_v4(), policy(), stamp(10)),
            Err(EgressError::InvalidRange)
        );
        let mut s = snapshot();
        s.object_bytes = 99;
        let tail = ReaderRequest {
            offset: 95,
            ..request(&s, 4)
        };
        assert!(matches!(
            plan_egress(s, tail, Uuid::new_v4(), policy(), stamp(10)),
            Ok(EgressPlan::New {
                used_requests: 3,
                ..
            })
        ));
        let mut s = snapshot();
        s.retention_deadline = stamp(90);
        let req = request(&s, 5);
        let long = Some(EgressPolicyInputs {
            limit_bytes: 20,
            limit_requests: 56,
            new_lease_until: stamp(71),
        });
        assert_eq!(
            plan_egress(s, req, Uuid::new_v4(), long, stamp(10)),
            Err(EgressError::InvalidState)
        );
    }
}
