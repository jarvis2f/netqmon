use tokio_rustls::rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};

const SYNTHETIC_CA_CHAIN: &str = r#"-----BEGIN CERTIFICATE-----
MIIBzzCCAXagAwIBAgIUVSEQ4m4B+BbM1TZq6x3qaNRLaHMwCgYIKoZIzj0EAwIw
JzElMCMGA1UEAwwcTmV0UU1vbiBBY3RpdmUgUHJvYmUgVGVzdCBDQTAeFw0yNjEy
MTgwMDE3MTBaFw0zNjEyMTUwMDE3MTBaMBQxEjAQBgNVBAMMCTEyNy4wLjAuMTBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABMIpM+FF4QLypvfauIhZ6FaHH5UFYHls
VgJbJ+Lln1NA4II7PrRiNXR7bDpRORger4nkm2FBMmeUfwvRRQBv5HWjgZIwgY8w
GgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MAwGA1UdEwEB/wQCMAAwDgYDVR0P
AQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMB0GA1UdDgQWBBTgkx2QnWn0
OLSPxW6FTrFcoPyXljAfBgNVHSMEGDAWgBQz8MBPwBPfD9eqfB+RejtR7BmPBDAK
BggqhkjOPQQDAgNHADBEAiAfGq7kPf1GfV97kOJHVXnRNMGhBHASQI/Kif49rpBW
TQIgIDVjH6ennqfamxEgJN3dbat9VDr/aWZKYAHW+bKQzaE=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBsjCCAVmgAwIBAgIUfQ/pteQsjau8iQShg1Olwz51hBwwCgYIKoZIzj0EAwIw
JzElMCMGA1UEAwwcTmV0UU1vbiBBY3RpdmUgUHJvYmUgVGVzdCBDQTAeFw0yNjEy
MTgwMDE3MDhaFw0zNjEyMTUwMDE3MDhaMCcxJTAjBgNVBAMMHE5ldFFNb24gQWN0
aXZlIFByb2JlIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATJ08qR
zzaRUxR2P5n6uH6f0YcNaPUYFdOXx57dFbG2kFjXdJiTRkfZwFJj6rpsNeg3kRnD
QFYoFzNnjHjNV+/Mo2MwYTAdBgNVHQ4EFgQUM/DAT8AT3w/XqnwfkXo7UewZjwQw
HwYDVR0jBBgwFoAUM/DAT8AT3w/XqnwfkXo7UewZjwQwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDRwAwRAIgaiMhk56m4xBA8Uzw
6dbuwA8lBqhaYUj9YTZCgM4tVP0CIAXIFOjQGAl0gCLT/ZVMtLFWz7bmXYl8pZKe
gNq10L5H
-----END CERTIFICATE-----
"#;

const SYNTHETIC_LEAF_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYhcqz3sW5S+634Lh
u1dqmuc382OpXUtQl5RzfyAujVOhRANCAATCKTPhReEC8qb32riIWehWhx+VBWB5
bFYCWyfi5Z9TQOCCOz60YjV0e2w6UTkYHq+J5JthQTJnlH8L0UUAb+R1
-----END PRIVATE KEY-----
"#;

pub(super) fn synthetic_certificates() -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(SYNTHETIC_CA_CHAIN.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("synthetic certificate chain")
}

pub(super) fn synthetic_server_config() -> ServerConfig {
    let certificates = synthetic_certificates();
    let key =
        PrivateKeyDer::from_pem_slice(SYNTHETIC_LEAF_KEY.as_bytes()).expect("synthetic leaf key");
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .expect("synthetic TLS server config")
}

pub(super) fn synthetic_root_store() -> RootCertStore {
    let certificates = synthetic_certificates();
    let ca = certificates
        .last()
        .expect("synthetic chain must contain the CA certificate");
    let mut roots = RootCertStore::empty();
    roots
        .add(ca.clone())
        .expect("synthetic CA certificate must be a valid root");
    roots
}
