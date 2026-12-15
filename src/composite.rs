//! Composite post-quantum SSH keys: ML-DSA-44 + Ed25519, two HEM keys served
//! as one SSH key.
//!
//! The format is OpenSSH's `ssh-mldsa-eddsa.c` (draft-ietf-sshm-composite-sigs-01,
//! combiner of draft-ietf-lamps-pq-composite-sigs-18):
//!
//! - public key: `string ALG`, `string (mldsa44_pk[1312] || ed25519_pk[32])`
//! - signature:  `string ALG`, `string (mldsa44_sig[2420] || ed25519_sig[64])`
//! - both halves sign `M' = PREFIX || LABEL || 0x00 || SHA-512(M)` (the SSH
//!   context is empty); ML-DSA is pure ML-DSA with the FIPS 204 context
//!   `LABEL`, Ed25519 is plain Ed25519. A verifier checks both.
//!
//! The two private halves are independent keys (the draft forbids reusing
//! component key material): the Ed25519 half is a key of its own, never an
//! SSH key served alone.
//!
//! Name: OpenSSH 10.4 / 10.5 call it `ssh-mldsa44-ed25519@openssh.com`; 10.6
//! renamed it `ssh-mldsa44-ed25519` (IANA codepoint, 2026-09-02) with the
//! format unchanged. ssh-key 0.6 holds only names with an `@`, so the agent
//! serves the 10.4 / 10.5 name for now.

use sha2::{Digest, Sha512};
use ssh_key::public::{KeyData, OpaquePublicKey};
use ssh_key::{Algorithm, AlgorithmName, Signature};

/// The algorithm name served (OpenSSH 10.4 / 10.5).
pub const ALG: &str = "ssh-mldsa44-ed25519@openssh.com";
/// `COMPOSITE_PREFIX` of ssh-mldsa-eddsa.c.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// `COMPOSITE_LABEL` of ssh-mldsa-eddsa.c: in `M'` and the ML-DSA context.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
/// ML-DSA-44 public key and signature sizes (FIPS 204).
pub const MLDSA44_PK: usize = 1312;
pub const MLDSA44_SIG: usize = 2420;
const ED25519_PK: usize = 32;
const ED25519_SIG: usize = 64;

pub fn algorithm() -> Algorithm {
    Algorithm::Other(AlgorithmName::new(ALG).expect("a name with an @"))
}

/// Whether a key is a composite one (served from two HEM keys).
pub fn is_composite(key: &KeyData) -> bool {
    key.algorithm() == algorithm()
}

/// The SSH public key of the pair.
pub fn public_key(mldsa_pk: &[u8], ed25519_pk: &[u8]) -> Result<KeyData, String> {
    if mldsa_pk.len() != MLDSA44_PK || ed25519_pk.len() != ED25519_PK {
        return Err(format!(
            "composite key: ML-DSA-44 public key is {} bytes (needs {MLDSA44_PK}), Ed25519 {} (needs {ED25519_PK})",
            mldsa_pk.len(),
            ed25519_pk.len()
        ));
    }
    let blob = [mldsa_pk, ed25519_pk].concat();
    Ok(KeyData::Other(OpaquePublicKey::new(blob, algorithm())))
}

/// What both halves sign for the SSH data `data`.
pub fn m_prime(data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(0); // the length of the (empty) SSH context
    m.extend_from_slice(&Sha512::digest(data));
    m
}

/// The SSH signature from the two halves' signatures of `m_prime`.
pub fn signature(mldsa_sig: &[u8], ed25519_sig: &[u8]) -> Result<Signature, String> {
    if mldsa_sig.len() != MLDSA44_SIG || ed25519_sig.len() != ED25519_SIG {
        return Err(format!(
            "composite signature: ML-DSA-44 {} bytes (needs {MLDSA44_SIG}), Ed25519 {} (needs {ED25519_SIG})",
            mldsa_sig.len(),
            ed25519_sig.len()
        ));
    }
    Signature::new(algorithm(), [mldsa_sig, ed25519_sig].concat()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::PublicKey;

    #[test]
    fn m_prime_layout() {
        let m = m_prime(b"data");
        assert_eq!(m.len(), 32 + 30 + 1 + 64);
        assert!(m.starts_with(b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\0"));
        assert_eq!(&m[63..], Sha512::digest(b"data").as_slice());
    }

    #[test]
    fn public_key_line_round_trips() {
        let k = public_key(&[1u8; MLDSA44_PK], &[2u8; 32]).unwrap();
        let line = PublicKey::new(k.clone(), "c").to_openssh().unwrap();
        assert!(line.starts_with("ssh-mldsa44-ed25519@openssh.com AAAAH3NzaC1tbGRzYTQ0LWVkMjU1MTlAb3BlbnNzaC5jb20AAAVA"));
        let back = PublicKey::from_openssh(&line).unwrap();
        assert_eq!(back.key_data(), &k);
        assert!(is_composite(&k));
        assert!(public_key(&[1u8; 10], &[2u8; 32]).is_err());
    }

    #[test]
    fn signature_is_the_two_halves() {
        let s = signature(&[3u8; MLDSA44_SIG], &[4u8; 64]).unwrap();
        assert_eq!(s.algorithm(), algorithm());
        assert_eq!(s.as_bytes().len(), MLDSA44_SIG + 64);
        assert!(signature(&[3u8; 10], &[4u8; 64]).is_err());
    }

    /// The construction verifies as OpenSSH's crypto_sign_mldsa44_ed25519_verify
    /// does: ML-DSA-44 with context LABEL over M', Ed25519 over M'.
    #[test]
    fn halves_verify_as_openssh_does() {
        use ed25519_dalek::Signer as _;
        use ml_dsa::{ExpandedSigningKey, MlDsa44};

        let data = b"ssh userauth data";
        let m = m_prime(data);
        let dsa = ExpandedSigningKey::<MlDsa44>::from_seed(&[7u8; 32].into());
        let msig = dsa.sign_deterministic(&m, LABEL).unwrap();
        let ed = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let esig = ed.sign(&m);
        let sig = signature(&msig.encode(), &esig.to_bytes()).unwrap();

        let (mpart, epart) = sig.as_bytes().split_at(MLDSA44_SIG);
        let ms = ml_dsa::Signature::<MlDsa44>::try_from(mpart).unwrap();
        assert!(dsa.verifying_key().verify_with_context(&m_prime(data), LABEL, &ms));
        let es = ed25519_dalek::Signature::from_bytes(epart.try_into().unwrap());
        ed.verifying_key().verify_strict(&m_prime(data), &es).unwrap();
    }
}
