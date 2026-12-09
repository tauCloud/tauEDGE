#pragma once

// Test PKI for the Hysteria 2 loopback tests, generated once with:
//   openssl ecparam -name prime256v1 -genkey -noout -out ca.key
//   openssl req -x509 -new -key ca.key -sha256 -days 36500 -subj "/CN=tau_proxy hysteria2 test CA" \
//       -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.pem
//   openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out localhost.key
//   openssl req -new -key localhost.key -subj "/CN=localhost" -out localhost.csr
//   openssl x509 -req -in localhost.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 36500 -sha256 \
//       -extfile ext.cnf -out localhost.pem   # serverAuth, SAN DNS:localhost, IP:127.0.0.1, IP:::1
// The PEM files next to this header hold the same data; the CA key was discarded.
namespace hysteria2_test
{
inline constexpr const char* ca_pem = R"(-----BEGIN CERTIFICATE-----
MIIBaDCCAQ6gAwIBAgIJANM5QmAkE6OLMAoGCCqGSM49BAMCMCYxJDAiBgNVBAMM
G3RhdV9wcm94eSBoeXN0ZXJpYTIgdGVzdCBDQTAgFw0yNjEyMDkxMzQ0MjlaGA8y
MTI2MTExNTEzNDQyOVowJjEkMCIGA1UEAwwbdGF1X3Byb3h5IGh5c3RlcmlhMiB0
ZXN0IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEyB4x8NnVQQf6/2jO0Z7y
T7sA+/6hgd6mIOjWcR+j4UmBNYmS0Hidm3sovUKReobCYAeIMQOfcy7zEiviYjPS
f6MjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0E
AwIDSAAwRQIgWMrsVbOC2E5ErC6Qs3RSdFTPmMgBkpx0mzOYHpXydncCIQDgNYwp
OXB/uFTytGtWzYJWy272Hmp9mBmpbR3e+Y0spw==
-----END CERTIFICATE-----
)";

inline constexpr const char* localhost_pem = R"(-----BEGIN CERTIFICATE-----
MIIBkzCCATmgAwIBAgIJANr6KcHXTpK8MAoGCCqGSM49BAMCMCYxJDAiBgNVBAMM
G3RhdV9wcm94eSBoeXN0ZXJpYTIgdGVzdCBDQTAgFw0yNjEyMDkxMzQ0MjlaGA8y
MTI2MTExNTEzNDQyOVowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAEBKGRSHvq+YszHLVdgCSEn910XHH0pBKnDQEABeIpFhj5
EWUn5x1TvQwBAdHRZigdPs+GyaBs6QzPRhcqGoyBEqNgMF4wCQYDVR0TBAIwADAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwLAYDVR0RBCUwI4IJ
bG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAAAAAAAAABMAoGCCqGSM49BAMCA0gA
MEUCIAYir4sVs2doDSF3oTQrwW1DG8ZSCwRtgyyFpCytbQzEAiEArQdxuH7UTKcS
RFkyJs2gDP7i86lUo3rAzl3aagI8/fI=
-----END CERTIFICATE-----
)";

inline constexpr const char* localhost_key = R"(-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgicj4xIw94jOefBU7
u7qexsegJcodLlfVnsbMh2JL2XahRANCAAQEoZFIe+r5izMctV2AJISf3XRccfSk
EqcNAQAF4ikWGPkRZSfnHVO9DAEB0dFmKB0+z4bJoGzpDM9GFyoajIES
-----END PRIVATE KEY-----
)";

/// SHA-256 of the DER leaf certificate, the form of Hysteria's pinSHA256.
inline constexpr const char* localhost_sha256 = "3ee4bc68b45f1d63203fcdb2bb786ed9dd958f83cef042b989f96097c8fb079c";
} // namespace hysteria2_test
