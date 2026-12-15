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
//! Names: OpenSSH 10.6 calls it `ssh-mldsa44-ed25519` (IANA codepoint,
//! 2026-09-02); 10.4 / 10.5 called it `ssh-mldsa44-ed25519@openssh.com`,
//! with the same format. The agent lists such a key under both: OpenSSH skips
//! the key types it does not know (authfd.c), so either client finds the one
//! it knows, and the signature carries the name it asked with.

use sha2::{Digest, Sha512};
use ssh_key::public::{KeyData, MlDsa44Ed25519PublicKey, OpaquePublicKey};
use ssh_key::{Algorithm, AlgorithmName, Signature};

/// The name since OpenSSH 10.6.
pub const ALG: &str = "ssh-mldsa44-ed25519";
/// The name of OpenSSH 10.4 / 10.5.
pub const ALG_EXPERIMENTAL: &str = "ssh-mldsa44-ed25519@openssh.com";
/// `COMPOSITE_PREFIX` of ssh-mldsa-eddsa.c.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// `COMPOSITE_LABEL` of ssh-mldsa-eddsa.c: in `M'` and the ML-DSA context.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
/// ML-DSA-44 public key and signature sizes (FIPS 204).
pub const MLDSA44_PK: usize = 1312;
pub const MLDSA44_SIG: usize = 2420;
const ED25519_PK: usize = 32;
const ED25519_SIG: usize = 64;

fn experimental_algorithm() -> Algorithm {
    Algorithm::Other(AlgorithmName::new(ALG_EXPERIMENTAL).expect("a name with an @"))
}

/// Whether a key is a composite one, under either name.
pub fn is_composite(key: &KeyData) -> bool {
    matches!(key, KeyData::MlDsa44Ed25519(_)) || key.algorithm() == experimental_algorithm()
}

/// The SSH public key of the pair, under the OpenSSH 10.6 name.
pub fn public_key(mldsa_pk: &[u8], ed25519_pk: &[u8]) -> Result<KeyData, String> {
    if mldsa_pk.len() != MLDSA44_PK || ed25519_pk.len() != ED25519_PK {
        return Err(format!(
            "composite key: ML-DSA-44 public key is {} bytes (needs {MLDSA44_PK}), Ed25519 {} (needs {ED25519_PK})",
            mldsa_pk.len(),
            ed25519_pk.len()
        ));
    }
    let k = MlDsa44Ed25519PublicKey::new([mldsa_pk, ed25519_pk].concat()).map_err(|e| e.to_string())?;
    Ok(KeyData::MlDsa44Ed25519(k))
}

/// The same key as either name: the 10.6 one (`KeyData::MlDsa44Ed25519`) for
/// a key line of either, `None` for another key type.
pub fn normalise(key: &KeyData) -> Option<KeyData> {
    match key {
        KeyData::MlDsa44Ed25519(_) => Some(key.clone()),
        KeyData::Other(o) if o.algorithm() == experimental_algorithm() => {
            MlDsa44Ed25519PublicKey::new(o.as_ref()).ok().map(KeyData::MlDsa44Ed25519)
        }
        _ => None,
    }
}

/// The key under the OpenSSH 10.4 / 10.5 name.
pub fn experimental(key: &KeyData) -> Option<KeyData> {
    let KeyData::MlDsa44Ed25519(k) = key else { return None };
    Some(KeyData::Other(OpaquePublicKey::new(k.to_bytes(), experimental_algorithm())))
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

/// The SSH signature from the two halves' signatures of `m_prime`, under
/// the 10.6 name or (`experimental`) the 10.4 / 10.5 one.
pub fn signature(mldsa_sig: &[u8], ed25519_sig: &[u8], experimental: bool) -> Result<Signature, String> {
    if mldsa_sig.len() != MLDSA44_SIG || ed25519_sig.len() != ED25519_SIG {
        return Err(format!(
            "composite signature: ML-DSA-44 {} bytes (needs {MLDSA44_SIG}), Ed25519 {} (needs {ED25519_SIG})",
            mldsa_sig.len(),
            ed25519_sig.len()
        ));
    }
    let alg = if experimental { experimental_algorithm() } else { Algorithm::MlDsa44Ed25519 };
    Signature::new(alg, [mldsa_sig, ed25519_sig].concat()).map_err(|e| e.to_string())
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
    fn both_names_round_trip() {
        let k = public_key(&[1u8; MLDSA44_PK], &[2u8; 32]).unwrap();
        let line = PublicKey::new(k.clone(), "c").to_openssh().unwrap();
        assert!(line.starts_with("ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA"));
        assert_eq!(PublicKey::from_openssh(&line).unwrap().key_data(), &k);

        let old = experimental(&k).unwrap();
        let old_line = PublicKey::new(old.clone(), "c").to_openssh().unwrap();
        assert!(old_line.starts_with("ssh-mldsa44-ed25519@openssh.com AAAAH3NzaC1tbGRzYTQ0LWVkMjU1MTlAb3BlbnNzaC5jb20AAAVA"));
        let parsed = PublicKey::from_openssh(&old_line).unwrap();
        assert_eq!(normalise(parsed.key_data()), Some(k.clone()));
        assert!(is_composite(&k) && is_composite(&old));
        assert!(public_key(&[1u8; 10], &[2u8; 32]).is_err());
    }

    #[test]
    fn signature_is_the_two_halves() {
        let s = signature(&[3u8; MLDSA44_SIG], &[4u8; 64], false).unwrap();
        assert_eq!(s.algorithm(), Algorithm::MlDsa44Ed25519);
        assert_eq!(s.as_bytes().len(), MLDSA44_SIG + 64);
        assert_eq!(signature(&[3u8; MLDSA44_SIG], &[4u8; 64], true).unwrap().algorithm(), experimental_algorithm());
        assert!(signature(&[3u8; 10], &[4u8; 64], false).is_err());
    }

    /// Our halves, joined, verify with ssh-key's own composite verifier (an
    /// independent implementation, tested on OpenSSH's known answers).
    #[test]
    fn verifies_with_ssh_key() {
        use ed25519_dalek::Signer as _;
        use ml_dsa::{ExpandedSigningKey, MlDsa44};
        use signature::Verifier as _;

        let data = b"ssh userauth data";
        let m = m_prime(data);
        let dsa = ExpandedSigningKey::<MlDsa44>::from_seed(&[7u8; 32].into());
        let msig = dsa.sign_deterministic(&m, LABEL).unwrap();
        let ed = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let esig = ed.sign(&m);
        let sig = signature(&msig.encode(), &esig.to_bytes(), false).unwrap();

        let key = public_key(&dsa.verifying_key().encode(), ed.verifying_key().as_bytes()).unwrap();
        key.verify(data, &sig).expect("ssh-key verifies the composite signature");
        assert!(key.verify(b"other data", &sig).is_err());
    }
}
