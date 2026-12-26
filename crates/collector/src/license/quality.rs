use super::{OFFLINE_GRACE_SECONDS, PersistedIdentity};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    schema_version: u8,
    key_id: String,
    installation_id: Uuid,
    edition: String,
    license_status: String,
    features: Vec<String>,
    issued_at: i64,
    lease_valid_until: i64,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Access {
    pub(super) generation: u64,
    grant: Option<(Uuid, i64, i64)>,
}

impl Access {
    pub(super) fn current(self, now: i64) -> Option<(Uuid, u64, i64)> {
        let (id, start, end) = self.grant?;
        (start <= now && now < end).then_some((id, self.generation, end))
    }
    pub(super) fn update(&mut self, identity: Option<&PersistedIdentity>, now: i64) {
        self.update_with_keys(
            identity,
            option_env!("NETQMON_QUALITY_PUBLIC_KEYS").unwrap_or(""),
            now,
        );
    }
    fn update_with_keys(&mut self, identity: Option<&PersistedIdentity>, keys: &str, now: i64) {
        let grant = identity.and_then(|i| verify(i, keys, now));
        if self.current(now).map(|v| v.0) != grant.map(|v| v.0) || grant.is_none() {
            self.generation = self.generation.saturating_add(1);
        }
        self.grant = grant;
    }
    pub(super) fn enable_demo_pro(&mut self) {
        self.generation = self.generation.saturating_add(1);
        self.grant = Some((
            Uuid::from_u128(0xde00_de00_de00_de00_de00_de00_de00_0001),
            0,
            i64::MAX,
        ));
    }
    #[cfg(test)]
    pub(super) fn update_with_test_keys(
        &mut self,
        identity: Option<&PersistedIdentity>,
        keys: &str,
        now: i64,
    ) {
        self.update_with_keys(identity, keys, now);
    }
}

fn verify(identity: &PersistedIdentity, keys: &str, now: i64) -> Option<(Uuid, i64, i64)> {
    let token = identity.signed_entitlement.as_deref()?;
    if token.len() > 8192
        || identity.edition != "pro"
        || identity.license_status != "active"
        || identity.installation_credential.as_deref()?.is_empty()
    {
        return None;
    }
    let (payload, sig) = token.split_once('.')?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?).ok()?;
    let claims: Claims = serde_json::from_slice(&bytes).ok()?;
    let mut matches = keys
        .split(',')
        .filter_map(|entry| entry.trim().split_once(':'))
        .filter(|(id, _)| !id.is_empty() && *id == claims.key_id);
    let (_, key) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    let mut raw = [0; 32];
    hex::decode_to_slice(key, &mut raw).ok()?;
    VerifyingKey::from_bytes(&raw)
        .ok()?
        .verify_strict(&bytes, &signature)
        .ok()?;
    let last = identity.last_success_at?;
    let end = claims
        .lease_valid_until
        .min(identity.lease_valid_until?)
        .min(last.checked_add(OFFLINE_GRACE_SECONDS)?);
    (claims.schema_version == 1
        && claims.installation_id == identity.installation_id
        && claims.edition == "pro"
        && claims.license_status == "active"
        && claims.features.iter().any(|f| f == "quality_pro")
        && claims.issued_at <= now
        && last <= now
        && now < end)
        .then_some((claims.installation_id, claims.issued_at, end))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;

    const KEY_A_ID: &str = "test-key-a";
    const KEY_B_ID: &str = "test-key-b";
    const ISSUED_AT: i64 = 1_700_000_000;
    const NOW: i64 = ISSUED_AT + 60;
    const LEASE_UNTIL: i64 = NOW + 3600;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_key_hex(key: &SigningKey) -> String {
        hex::encode(key.verifying_key().to_bytes())
    }

    fn keyring(entries: &[(&str, &SigningKey)]) -> String {
        entries
            .iter()
            .map(|(id, key)| format!("{id}:{}", public_key_hex(key)))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn claims(installation_id: Uuid, issued_at: i64, lease_valid_until: i64) -> serde_json::Value {
        json!({
            "schema_version": 1,
            "key_id": KEY_A_ID,
            "installation_id": installation_id.to_string(),
            "edition": "pro",
            "license_status": "active",
            "features": ["quality_pro"],
            "issued_at": issued_at,
            "lease_valid_until": lease_valid_until,
        })
    }

    fn sign_bytes(key: &SigningKey, bytes: &[u8]) -> String {
        let signature = key.sign(bytes);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(bytes),
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }

    fn sign_claims(key: &SigningKey, claims: &serde_json::Value) -> String {
        sign_bytes(key, &serde_json::to_vec(claims).unwrap())
    }

    fn fixture_identity(token: String, installation_id: Uuid) -> PersistedIdentity {
        PersistedIdentity {
            signed_entitlement: Some(token),
            installation_id,
            installation_credential: Some("test-installation-credential".into()),
            last_success_at: Some(NOW - 10),
            edition: "pro".into(),
            license_status: "active".into(),
            lease_valid_until: Some(LEASE_UNTIL),
        }
    }

    struct Fixture {
        installation_id: Uuid,
        key: SigningKey,
        keys: String,
        identity: PersistedIdentity,
    }

    fn fixture() -> Fixture {
        let installation_id = Uuid::from_u128(0x1234);
        let key = signing_key(0x11);
        let token = sign_claims(&key, &claims(installation_id, ISSUED_AT, LEASE_UNTIL));
        let keys = keyring(&[(KEY_A_ID, &key)]);
        let identity = fixture_identity(token, installation_id);
        Fixture {
            installation_id,
            key,
            keys,
            identity,
        }
    }

    #[test]
    fn verify_accepts_valid_signed_lease() {
        let fixture = fixture();
        assert_eq!(
            verify(&fixture.identity, &fixture.keys, NOW),
            Some((fixture.installation_id, ISSUED_AT, LEASE_UNTIL))
        );
    }

    #[test]
    fn verify_clamps_end_to_lease_and_offline_grace() {
        let fixture = fixture();

        let mut identity = fixture.identity.clone();
        identity.lease_valid_until = Some(LEASE_UNTIL - 100);
        assert_eq!(
            verify(&identity, &fixture.keys, NOW),
            Some((fixture.installation_id, ISSUED_AT, LEASE_UNTIL - 100))
        );

        let shorter_claim = sign_claims(
            &fixture.key,
            &claims(fixture.installation_id, ISSUED_AT, LEASE_UNTIL - 200),
        );
        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(shorter_claim);
        assert_eq!(
            verify(&identity, &fixture.keys, NOW),
            Some((fixture.installation_id, ISSUED_AT, LEASE_UNTIL - 200))
        );

        let far_lease = NOW + 200_000;
        let token = sign_claims(
            &fixture.key,
            &claims(fixture.installation_id, ISSUED_AT, far_lease),
        );
        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(token);
        identity.lease_valid_until = Some(far_lease);
        identity.last_success_at = Some(NOW - 5);
        let grace_end = NOW - 5 + OFFLINE_GRACE_SECONDS;
        assert_eq!(
            verify(&identity, &fixture.keys, NOW),
            Some((fixture.installation_id, ISSUED_AT, grace_end))
        );
        assert!(verify(&identity, &fixture.keys, grace_end - 1).is_some());
        assert!(verify(&identity, &fixture.keys, grace_end).is_none());
    }

    #[test]
    fn verify_expires_after_offline_grace_and_handles_missing_timestamps() {
        let fixture = fixture();

        let mut identity = fixture.identity.clone();
        identity.last_success_at = Some(NOW - OFFLINE_GRACE_SECONDS);
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
        identity.last_success_at = Some(NOW - OFFLINE_GRACE_SECONDS + 1);
        assert!(verify(&identity, &fixture.keys, NOW).is_some());
        assert!(verify(&identity, &fixture.keys, NOW + 1).is_none());

        identity.last_success_at = None;
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        identity.last_success_at = Some(NOW + 1);
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        identity.last_success_at = Some(i64::MAX);
        identity.lease_valid_until = Some(i64::MAX);
        identity.signed_entitlement = Some(sign_claims(
            &fixture.key,
            &claims(fixture.installation_id, ISSUED_AT, i64::MAX),
        ));
        assert!(verify(&identity, &fixture.keys, i64::MAX).is_none());

        identity.lease_valid_until = None;
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
    }

    #[test]
    fn verify_rejects_expired_future_and_revoked_identity_state() {
        let fixture = fixture();

        assert!(verify(&fixture.identity, &fixture.keys, LEASE_UNTIL).is_none());
        assert!(verify(&fixture.identity, &fixture.keys, LEASE_UNTIL - 1).is_some());

        let mut identity = fixture.identity.clone();
        identity.lease_valid_until = Some(NOW);
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
        assert!(verify(&identity, &fixture.keys, NOW - 1).is_some());

        let mut identity = fixture.identity.clone();
        identity.last_success_at = Some(ISSUED_AT - 10);
        assert!(verify(&identity, &fixture.keys, ISSUED_AT - 1).is_none());
        assert!(verify(&identity, &fixture.keys, ISSUED_AT).is_some());

        let mut identity = fixture.identity.clone();
        identity.edition = "community".into();
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
        identity.edition = "pro".into();

        identity.license_status = "revoked".into();
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
        identity.license_status = "expired".into();
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
        identity.license_status = "active".into();

        identity.installation_credential = None;
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
        identity.installation_credential = Some(String::new());
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
        identity.installation_credential = Some("test-installation-credential".into());

        identity.signed_entitlement = None;
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
    }

    #[test]
    fn verify_rejects_claim_permission_revocation_and_schema_mismatch() {
        let fixture = fixture();

        for invalid in [
            json!({
                "schema_version": 1,
                "key_id": KEY_A_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "pro",
                "license_status": "revoked",
                "features": ["quality_pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
            }),
            json!({
                "schema_version": 1,
                "key_id": KEY_A_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "community",
                "license_status": "active",
                "features": ["quality_pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
            }),
            json!({
                "schema_version": 1,
                "key_id": KEY_A_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "pro",
                "license_status": "active",
                "features": ["traffic_pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
            }),
            json!({
                "schema_version": 1,
                "key_id": KEY_A_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "pro",
                "license_status": "active",
                "features": ["Quality_Pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
            }),
            json!({
                "schema_version": 2,
                "key_id": KEY_A_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "pro",
                "license_status": "active",
                "features": ["quality_pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
            }),
            json!({
                "schema_version": 1,
                "key_id": KEY_A_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "pro",
                "license_status": "active",
                "features": ["quality_pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
                "unexpected": true,
            }),
        ] {
            let mut identity = fixture.identity.clone();
            identity.signed_entitlement = Some(sign_claims(&fixture.key, &invalid));
            assert!(verify(&identity, &fixture.keys, NOW).is_none());
        }

        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(sign_claims(
            &fixture.key,
            &json!({
                "schema_version": 1,
                "key_id": KEY_A_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "pro",
                "license_status": "active",
                "features": ["traffic_pro", "quality_pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
            }),
        ));
        assert!(verify(&identity, &fixture.keys, NOW).is_some());
    }

    #[test]
    fn verify_binds_signed_claims_to_installation_id() {
        let fixture = fixture();
        let other = Uuid::from_u128(0x5678);

        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(sign_claims(
            &fixture.key,
            &claims(other, ISSUED_AT, LEASE_UNTIL),
        ));
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        let mut identity = fixture.identity.clone();
        identity.installation_id = other;
        assert!(verify(&identity, &fixture.keys, NOW).is_none());
    }

    #[test]
    fn verify_rejects_tampering_and_malformed_tokens() {
        let fixture = fixture();
        let original = fixture.identity.signed_entitlement.clone().unwrap();
        let (_, signature) = original.split_once('.').unwrap();

        let tampered_bytes =
            serde_json::to_vec(&claims(fixture.installation_id, ISSUED_AT, LEASE_UNTIL + 1))
                .unwrap();
        let tampered_payload = format!("{}.{signature}", URL_SAFE_NO_PAD.encode(tampered_bytes));
        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(tampered_payload);
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        let mut raw_signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
        raw_signature[0] ^= 0x01;
        let (payload, _) = original.split_once('.').unwrap();
        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(format!(
            "{payload}.{}",
            URL_SAFE_NO_PAD.encode(raw_signature)
        ));
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        let untrusted = signing_key(0x22);
        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(sign_claims(
            &untrusted,
            &claims(fixture.installation_id, ISSUED_AT, LEASE_UNTIL),
        ));
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(sign_claims(
            &fixture.key,
            &json!({
                "schema_version": 1,
                "key_id": KEY_B_ID,
                "installation_id": fixture.installation_id.to_string(),
                "edition": "pro",
                "license_status": "active",
                "features": ["quality_pro"],
                "issued_at": ISSUED_AT,
                "lease_valid_until": LEASE_UNTIL,
            }),
        ));
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        let mut padded = vec![b' '; 8192];
        padded.extend(
            serde_json::to_vec(&claims(fixture.installation_id, ISSUED_AT, LEASE_UNTIL)).unwrap(),
        );
        let oversized = sign_bytes(&fixture.key, &padded);
        assert!(oversized.len() > 8192);
        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = Some(oversized);
        assert!(verify(&identity, &fixture.keys, NOW).is_none());

        let short_signature = format!("{payload}.{}", URL_SAFE_NO_PAD.encode([0_u8; 63]));
        let malformed = [
            None,
            Some(String::new()),
            Some("no-dot".to_owned()),
            Some("!!!.AAAA".to_owned()),
            Some(format!("{payload}.!!!")),
            Some(format!("{payload}.{signature}.trailing")),
            Some(short_signature),
            Some("[]".to_owned()),
        ];
        for token in malformed {
            let mut identity = fixture.identity.clone();
            identity.signed_entitlement = token;
            assert!(verify(&identity, &fixture.keys, NOW).is_none());
        }
    }

    #[test]
    fn verify_rotates_trust_anchors_and_rejects_ambiguous_keys() {
        let fixture = fixture();
        let key_b = signing_key(0x22);
        let key_a = &fixture.key;
        let both = keyring(&[(KEY_A_ID, key_a), (KEY_B_ID, &key_b)]);
        let only_b = keyring(&[(KEY_B_ID, &key_b)]);

        assert!(verify(&fixture.identity, &both, NOW).is_some());
        assert!(verify(&fixture.identity, &only_b, NOW).is_none());

        let rotated_claims = json!({
            "schema_version": 1,
            "key_id": KEY_B_ID,
            "installation_id": fixture.installation_id.to_string(),
            "edition": "pro",
            "license_status": "active",
            "features": ["quality_pro"],
            "issued_at": ISSUED_AT,
            "lease_valid_until": LEASE_UNTIL,
        });
        let mut rotated = fixture.identity.clone();
        rotated.signed_entitlement = Some(sign_claims(&key_b, &rotated_claims));
        assert!(verify(&rotated, &both, NOW).is_some());
        assert!(verify(&rotated, &only_b, NOW).is_some());
        assert!(verify(&rotated, &fixture.keys, NOW).is_none());

        let key_a_hex = public_key_hex(key_a);
        let mixed = format!(" noise , , :deadbeef , {KEY_A_ID}:{key_a_hex} ");
        assert!(verify(&fixture.identity, &mixed, NOW).is_some());

        let duplicate = format!("{KEY_A_ID}:{key_a_hex},{KEY_A_ID}:{key_a_hex}");
        assert!(verify(&fixture.identity, &duplicate, NOW).is_none());

        let invalid_hex = format!("{KEY_A_ID}:not-hex");
        assert!(verify(&fixture.identity, &invalid_hex, NOW).is_none());

        let short_hex = format!("{KEY_A_ID}:{}", "00".repeat(31));
        assert!(verify(&fixture.identity, &short_hex, NOW).is_none());

        let wrong_id = format!("{KEY_B_ID}:{key_a_hex}");
        assert!(verify(&fixture.identity, &wrong_id, NOW).is_none());

        assert!(verify(&fixture.identity, "", NOW).is_none());
    }

    #[test]
    fn access_current_enforces_half_open_window() {
        let installation_id = Uuid::from_u128(7);
        let access = Access {
            generation: 4,
            grant: Some((installation_id, 100, 200)),
        };
        assert_eq!(access.current(99), None);
        assert_eq!(access.current(100), Some((installation_id, 4, 200)));
        assert_eq!(access.current(199), Some((installation_id, 4, 200)));
        assert_eq!(access.current(200), None);
        assert_eq!(access.current(i64::MAX), None);
        assert_eq!(Access::default().current(100), None);
    }

    #[test]
    fn access_update_clears_revoked_or_invalid_leases_and_bumps_generation() {
        let fixture = fixture();
        let mut access = Access::default();
        access.update(None, NOW);
        assert_eq!(access.generation, 1);
        assert!(access.current(NOW).is_none());

        let mut access = Access {
            generation: 2,
            grant: Some((fixture.installation_id, NOW - 100, NOW + 100)),
        };
        access.update(None, NOW);
        assert_eq!(access.generation, 3);
        assert!(access.current(NOW).is_none());
        assert!(access.grant.is_none());

        let mut identity = fixture.identity.clone();
        identity.signed_entitlement = None;
        access.update(Some(&identity), NOW);
        assert_eq!(access.generation, 4);
        assert!(access.current(NOW).is_none());

        identity.signed_entitlement = Some("not-a-signed-token".into());
        access.update(Some(&identity), NOW);
        assert_eq!(access.generation, 5);
        assert!(access.current(NOW).is_none());

        identity.edition = "community".into();
        identity.license_status = "revoked".into();
        access.update(Some(&identity), NOW);
        assert_eq!(access.generation, 6);
        assert!(access.current(NOW).is_none());
    }

    #[test]
    fn access_generation_saturates_on_repeated_clears() {
        let installation_id = Uuid::from_u128(9);
        let mut access = Access {
            generation: u64::MAX,
            grant: Some((installation_id, 0, 100)),
        };
        access.update(None, 50);
        assert_eq!(access.generation, u64::MAX);
        assert!(access.current(50).is_none());
    }
}
