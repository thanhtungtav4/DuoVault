//! Proof-of-possession mức trait + fake cho spike S10.
//!
//! **Không** chọn thuật toán ký vé/PoP và không khóa crypto G2: fake ở
//! đây chỉ mô phỏng hợp đồng "server đã xác minh PoP trên payload
//! canonical gắn exact mọi trường" bằng so khớp exact từng trường với
//! payload kỳ vọng do server dựng. Nó không phải chữ ký, không chứng
//! minh tính sở hữu khóa thiết bị thật, và không thay được ADR G1/G2.
//! Khẳng định trả về là
//! [`VerifiedProofOfPossessionAssertion`] của domain — đúng kiểu tầng
//! gọi thật sẽ mint sau khi xác minh thật.

use duovault_domain::access_ticket::{
    AudienceDigest, BodyDigest, ByteRange, ChallengeDigest, CiphertextDigest, MembershipVersion,
    ObjectVersion, TicketMethod, TicketOperation, VerifiedProofOfPossessionAssertion,
};
use duovault_domain::ids::{AccountId, DeviceId, ItemId, SpaceId, TicketId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::lease::PolicyVersion;
use duovault_domain::space::Epoch;

/// Payload canonical PoP giả lập: đúng tập trường của
/// `ProofOfPossessionFingerprint` trong domain (ticket/method/space/
/// object/range/body hash/audience/thời điểm + challenge và các trục
/// fence). Đột biến bất kỳ trường nào phải làm xác minh thất bại.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalPop {
    pub ticket_id: TicketId,
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub item_id: ItemId,
    pub operation: TicketOperation,
    pub method: TicketMethod,
    pub range: Option<ByteRange>,
    pub body_digest: BodyDigest,
    pub audience_digest: AudienceDigest,
    pub membership_version: MembershipVersion,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    pub object_version: ObjectVersion,
    pub ciphertext_digest: CiphertextDigest,
    pub challenge_digest: ChallengeDigest,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

impl CanonicalPop {
    /// Mint khẳng định domain từ payload này. Chỉ gọi sau khi xác minh
    /// (fake) đạt — mint khi chưa xác minh là phá vỡ hợp đồng tầng gọi
    /// của domain, kể cả trong harness.
    #[must_use]
    pub fn into_assertion(self) -> VerifiedProofOfPossessionAssertion {
        VerifiedProofOfPossessionAssertion::from_server_verification(
            self.ticket_id,
            self.account_id,
            self.device_id,
            self.space_id,
            self.item_id,
            self.operation,
            self.method,
            self.range,
            self.body_digest,
            self.audience_digest,
            self.membership_version,
            self.epoch,
            self.policy_version,
            self.object_version,
            self.ciphertext_digest,
            self.challenge_digest,
            self.observed_at,
            self.valid_until,
        )
    }
}

/// Ranh giới xác minh PoP phía server. Implementation thật (thuật toán
/// ký, khóa thiết bị, challenge CSPRNG) chờ ADR G1/G2; spike chỉ dùng
/// fake dưới đây.
pub trait PopVerifier {
    /// Xác minh payload máy khách trình (`presented`) so với payload
    /// server kỳ vọng cho đúng request này (`expected`, gồm challenge
    /// server đã cấp cho lần trình này). Đạt thì trả khẳng định domain;
    /// lệch bất kỳ trường nào thì `None` (fail-closed, không khẳng định).
    fn verify(
        &self,
        presented: &CanonicalPop,
        expected: &CanonicalPop,
    ) -> Option<VerifiedProofOfPossessionAssertion>;
}

/// Fake xác minh PoP: khớp exact mọi trường canonical mới mint khẳng
/// định. Mô phỏng tính chất "đột biến một trường là chữ ký không còn
/// khớp" ở mức logic; không có mật mã thật nào ở đây.
#[derive(Debug, Clone, Copy, Default)]
pub struct FakeExactPopVerifier;

impl PopVerifier for FakeExactPopVerifier {
    fn verify(
        &self,
        presented: &CanonicalPop,
        expected: &CanonicalPop,
    ) -> Option<VerifiedProofOfPossessionAssertion> {
        (presented == expected).then(|| presented.into_assertion())
    }
}
