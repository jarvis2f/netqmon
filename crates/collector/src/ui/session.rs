use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionPayload {
    pub(crate) token: String,
    pub(crate) user_id: String,
    pub(crate) username: String,
    #[serde(rename = "expiresAt")]
    pub(crate) expires_at_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionError {
    SecretTooShort,
    Serialization,
}

fn mac(secret: &str, data: &[u8]) -> Result<Vec<u8>, SessionError> {
    if secret.len() < 32 {
        return Err(SessionError::SecretTooShort);
    }
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| SessionError::SecretTooShort)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub(crate) fn seal(payload: &SessionPayload, secret: &str) -> Result<String, SessionError> {
    let json = serde_json::to_vec(payload).map_err(|_| SessionError::Serialization)?;
    let encoded = URL_SAFE_NO_PAD.encode(json);
    let signature = mac(secret, encoded.as_bytes())?;
    Ok(format!("{encoded}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

pub(crate) fn open(value: &str, secret: &str, now_ms: u64) -> Option<SessionPayload> {
    let (encoded, signature) = value.split_once('.')?;
    if encoded.is_empty() || signature.is_empty() || signature.contains('.') {
        return None;
    }
    let supplied = URL_SAFE_NO_PAD.decode(signature).ok()?;
    let expected = mac(secret, encoded.as_bytes()).ok()?;
    if supplied.len() != expected.len() || !bool::from(supplied.ct_eq(&expected)) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let payload: SessionPayload = serde_json::from_slice(&bytes).ok()?;
    (payload.expires_at_ms > now_ms).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn payload() -> SessionPayload {
        SessionPayload {
            token: "t".into(),
            user_id: "u".into(),
            username: "n".into(),
            expires_at_ms: 1000,
        }
    }
    const SECRET: &str = "01234567890123456789012345678901";
    #[test]
    fn roundtrip_and_tampering() {
        let value = seal(&payload(), SECRET).unwrap();
        assert!(!value.contains('='));
        assert_eq!(open(&value, SECRET, 999), Some(payload()));
        let (a, b) = value.split_once('.').unwrap();
        assert!(open(&format!("{a}x.{b}"), SECRET, 0).is_none());
        assert!(open(&format!("{a}.{}x", &b[..b.len() - 1]), SECRET, 0).is_none());
        assert!(open(&value, SECRET, 1000).is_none());
        assert!(open(&format!("{value}.x"), SECRET, 0).is_none());
    }
    #[test]
    fn golden_js_vector() {
        let value = "eyJ0b2tlbiI6InQiLCJ1c2VySWQiOiJ1IiwidXNlcm5hbWUiOiJuIiwiZXhwaXJlc0F0IjoxMDAwfQ.52UTqxjV8qgNc3OXruRcRA7jMcY4qL0k4WQR3rDzwgU";
        assert_eq!(open(value, SECRET, 999), Some(payload()));
    }

    #[test]
    fn rejects_wrong_shape_and_payload_types_unknown_fields() {
        for v in ["", "a", "a.b.c", ".sig", "payload.", "%%%."] {
            assert!(open(v, SECRET, 0).is_none(), "{v}");
        }
        let json = URL_SAFE_NO_PAD
            .encode(br#"{"token":"t","userId":"u","username":"n","expiresAt":"1000"}"#);
        let sig = URL_SAFE_NO_PAD.encode(mac(SECRET, json.as_bytes()).unwrap());
        assert!(open(&format!("{json}.{sig}"), SECRET, 0).is_none());
        let json = URL_SAFE_NO_PAD
            .encode(br#"{"token":"t","userId":"u","username":"n","expiresAt":1000,"extra":true}"#);
        let sig = URL_SAFE_NO_PAD.encode(mac(SECRET, json.as_bytes()).unwrap());
        assert!(open(&format!("{json}.{sig}"), SECRET, 0).is_none());
    }
}
