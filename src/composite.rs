//! Composite post-quantum SSH keys, two HEM keys served as one SSH key:
//! ML-DSA-44 + Ed25519 and ML-DSA-87 + ECDSA P-384.
//!
//! ML-DSA-44 + Ed25519 is OpenSSH's `ssh-mldsa-eddsa.c`
//! (draft-ietf-sshm-composite-sigs-04, combiner of
//! RFC 10073):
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
//!
//! ML-DSA-87 + P-384 (`ssh-mldsa87-p384`, one name, since OpenSSH 10.7) is
//! `ssh-mldsa-ecdsa.c`, the same construction with its own label:
//!
//! - public key: `string ALG`, `string (mldsa87_pk[2592] || string point)`,
//!   the point uncompressed (97 bytes)
//! - signature:  `string ALG`, `string (mldsa87_sig[4627] || mpint r || mpint s)`,
//!   ECDSA over SHA-384 of `M'`

use p384::elliptic_curve::sec1::ToSec1Point;
use sha2::{Digest, Sha512};
use ssh_key::encoding::Decoder;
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

/// ML-DSA-87 + ECDSA P-384, since OpenSSH 10.7.
pub const ALG_P384: &str = "ssh-mldsa87-p384";
/// `COMPOSITE_LABEL` of ssh-mldsa-ecdsa.c.
pub const LABEL_P384: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
/// ML-DSA-87 public key and signature sizes (FIPS 204).
pub const MLDSA87_PK: usize = 2592;
pub const MLDSA87_SIG: usize = 4627;
/// An uncompressed P-384 point, and r and s side by side as the HEM signs.
const P384_POINT: usize = 97;
const P384_SIG: usize = 96;

/// Whether a key is an ML-DSA-87 + P-384 one.
pub fn is_p384(key: &KeyData) -> bool {
    matches!(key, KeyData::MlDsa87P384(_))
}

/// The SSH public key of an ML-DSA-87 + P-384 pair; `point` is SEC1, either
/// form (the HEM gives the compressed one), and has to be on the curve.
pub fn public_key_p384(mldsa_pk: &[u8], point: &[u8]) -> Result<KeyData, String> {
    if mldsa_pk.len() != MLDSA87_PK {
        return Err(format!("composite key: ML-DSA-87 public key is {} bytes (needs {MLDSA87_PK})", mldsa_pk.len()));
    }
    let ec = p384::PublicKey::from_sec1_bytes(point).map_err(|_| "composite key: not a P-384 public key".to_owned())?;
    let mut blob = Vec::with_capacity(4 + MLDSA87_PK + 4 + P384_POINT);
    blob.extend_from_slice(&((MLDSA87_PK + 4 + P384_POINT) as u32).to_be_bytes());
    blob.extend_from_slice(mldsa_pk);
    blob.extend_from_slice(&(P384_POINT as u32).to_be_bytes());
    blob.extend_from_slice(ec.to_sec1_point(false).as_bytes());
    let mut reader = Decoder::from_bytes(&blob).map_err(|e| e.to_string())?;
    KeyData::decode_as(&mut reader, Algorithm::MlDsa87P384).map_err(|e| e.to_string())
}

/// The SSH signature from the two halves' signatures of `m_prime`; `rs` is
/// ECDSA's `r || s`, 48 bytes each, as the HEM returns it.
pub fn signature_p384(mldsa_sig: &[u8], rs: &[u8]) -> Result<Signature, String> {
    if mldsa_sig.len() != MLDSA87_SIG || rs.len() != P384_SIG {
        return Err(format!(
            "composite signature: ML-DSA-87 {} bytes (needs {MLDSA87_SIG}), ECDSA P-384 {} (needs {P384_SIG})",
            mldsa_sig.len(),
            rs.len()
        ));
    }
    let mut blob = mldsa_sig.to_vec();
    let (r, s) = rs.split_at(P384_SIG / 2);
    put_mpint(&mut blob, r);
    put_mpint(&mut blob, s);
    Signature::new(Algorithm::MlDsa87P384, blob).map_err(|e| e.to_string())
}

/// RFC 4251 mpint of an unsigned big-endian number: no leading zeros, and one
/// zero byte before a set top bit.
fn put_mpint(out: &mut Vec<u8>, n: &[u8]) {
    let n = &n[n.iter().position(|b| *b != 0).unwrap_or(n.len())..];
    let pad = n.first().is_some_and(|b| b & 0x80 != 0);
    out.extend_from_slice(&((n.len() + usize::from(pad)) as u32).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(n);
}

fn experimental_algorithm() -> Algorithm {
    Algorithm::Other(AlgorithmName::new(ALG_EXPERIMENTAL).expect("a name with an @"))
}

/// Whether a key is a composite one, of either kind and under any name.
pub fn is_composite(key: &KeyData) -> bool {
    matches!(key, KeyData::MlDsa44Ed25519(_)) || key.algorithm() == experimental_algorithm() || is_p384(key)
}

/// The SSH public key of an ML-DSA-44 + Ed25519 pair, under the OpenSSH 10.6 name.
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

/// A composite key as the agent holds it: `KeyData::MlDsa44Ed25519` for an
/// ML-DSA-44 + Ed25519 key line of either name, an ML-DSA-87 + P-384 key as
/// it is; `None` for another key type.
pub fn normalise(key: &KeyData) -> Option<KeyData> {
    match key {
        KeyData::MlDsa44Ed25519(_) | KeyData::MlDsa87P384(_) => Some(key.clone()),
        KeyData::Other(o) if o.algorithm() == experimental_algorithm() => {
            MlDsa44Ed25519PublicKey::new(o.as_ref()).ok().map(KeyData::MlDsa44Ed25519)
        }
        _ => None,
    }
}

/// The key under the OpenSSH 10.4 / 10.5 name; `None` for one those releases
/// do not have (ML-DSA-87 + P-384).
pub fn experimental(key: &KeyData) -> Option<KeyData> {
    let KeyData::MlDsa44Ed25519(k) = key else { return None };
    Some(KeyData::Other(OpaquePublicKey::new(k.to_bytes(), experimental_algorithm())))
}

/// What both halves sign for the SSH data `data`; `label` is [`LABEL`] or
/// [`LABEL_P384`].
pub fn m_prime(label: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(PREFIX.len() + label.len() + 1 + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(label);
    m.push(0); // the length of the (empty) SSH context
    m.extend_from_slice(&Sha512::digest(data));
    m
}

/// The ML-DSA-44 + Ed25519 SSH signature from the two halves' signatures of
/// `m_prime`, under the 10.6 name or (`experimental`) the 10.4 / 10.5 one.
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
        let m = m_prime(LABEL, b"data");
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
        let m = m_prime(LABEL, data);
        let dsa = ExpandedSigningKey::<MlDsa44>::from_seed(&[7u8; 32].into());
        let msig = dsa.sign_deterministic(&m, LABEL).unwrap();
        let ed = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let esig = ed.sign(&m);
        let sig = signature(&msig.encode(), &esig.to_bytes(), false).unwrap();

        let key = public_key(&dsa.verifying_key().encode(), ed.verifying_key().as_bytes()).unwrap();
        key.verify(data, &sig).expect("ssh-key verifies the composite signature");
        assert!(key.verify(b"other data", &sig).is_err());
    }

    #[test]
    fn mpint() {
        for (n, want) in [
            (&[0u8, 0, 0x7f][..], &[0u8, 0, 0, 1, 0x7f][..]),
            (&[0x80, 1], &[0, 0, 0, 3, 0, 0x80, 1]),
            (&[0, 0x80], &[0, 0, 0, 2, 0, 0x80]),
            (&[0, 0], &[0, 0, 0, 0]),
        ] {
            let mut out = Vec::new();
            put_mpint(&mut out, n);
            assert_eq!(out, want);
        }
    }

    /// ML-DSA-87 + P-384: the key line from a compressed point (as the HEM
    /// gives it) and back; the two halves joined verify with ssh-key's own
    /// verifier, an independent implementation.
    #[test]
    fn mldsa87_p384() {
        use ml_dsa::{ExpandedSigningKey, MlDsa87};
        use p384::ecdsa::signature::Signer as _;
        use signature::Verifier as _;

        let dsa = ExpandedSigningKey::<MlDsa87>::from_seed(&[7u8; 32].into());
        let dsa_pk = dsa.verifying_key().encode();
        let ec = p384::ecdsa::SigningKey::from_slice(&[9u8; 48]).unwrap();
        let point = p384::PublicKey::from(ec.verifying_key());
        let compressed = point.to_sec1_point(true);
        assert_eq!(compressed.as_bytes().len(), 49);
        let key = public_key_p384(&dsa_pk, compressed.as_bytes()).unwrap();
        assert_eq!(key, public_key_p384(&dsa_pk, point.to_sec1_point(false).as_bytes()).unwrap());

        let line = PublicKey::new(key.clone(), "c").to_openssh().unwrap();
        assert!(line.starts_with(&format!("{ALG_P384} AAAA")));
        let parsed = PublicKey::from_openssh(&line).unwrap();
        assert_eq!(normalise(parsed.key_data()), Some(key.clone()));
        assert!(is_composite(&key) && is_p384(&key) && experimental(&key).is_none());
        assert!(public_key_p384(&dsa_pk[1..], compressed.as_bytes()).is_err());
        assert!(public_key_p384(&dsa_pk, &[4u8; 97]).is_err(), "off the curve");

        // Several messages: r or s with its top bit set, and without.
        for i in 0..16u8 {
            let data = [b"ssh userauth data".as_slice(), &[i]].concat();
            let m = m_prime(LABEL_P384, &data);
            assert_eq!(m.len(), 32 + 33 + 1 + 64);
            let msig = dsa.sign_deterministic(&m, LABEL_P384).unwrap();
            let esig: p384::ecdsa::Signature = ec.sign(&m); // SHA-384
            let sig = signature_p384(&msig.encode(), &esig.to_bytes()).unwrap();
            assert_eq!(sig.algorithm().as_str(), ALG_P384);
            key.verify(&data, &sig).expect("ssh-key verifies the composite signature");
            assert!(key.verify(b"other data", &sig).is_err());
        }
        assert!(signature_p384(&[0; 10], &[0; 96]).is_err());
    }

    /// The message the draft's example signatures are over.
    const VECTOR_MESSAGE: &[u8] = b"Was I sleeping, while the others suffered?";

    /// An SSH blob's `string`, and what follows it.
    fn string(b: &[u8]) -> (&[u8], &[u8]) {
        let (n, rest) = b.split_at(4);
        rest.split_at(u32::from_be_bytes(n.try_into().unwrap()) as usize)
    }

    /// draft-ietf-sshm-composite-sigs-04, ssh-mldsa44-ed25519: the key and
    /// the signature put together from their halves are the draft's bytes,
    /// and each half verifies over our `M'`.
    #[test]
    fn draft_vector_mldsa44_ed25519() {
        use ml_dsa::{MlDsa44, Signature as MlSignature, VerifyingKey};

        let blob = include_bytes!("../tests/vectors/ssh-mldsa44-ed25519.pub.bin");
        let (pk, ed_pk) = string(string(blob).1).0.split_at(MLDSA44_PK);
        let key = public_key(pk, ed_pk).unwrap();
        assert_eq!(PublicKey::new(key.clone(), "").to_bytes().unwrap(), blob);

        let blob = include_bytes!("../tests/vectors/ssh-mldsa44-ed25519.sig.bin");
        let (msig, esig) = string(string(blob).1).0.split_at(MLDSA44_SIG);
        let sig = signature(msig, esig, false).unwrap();
        assert_eq!(ssh_key::encoding::Encode::encode_vec(&sig).unwrap(), blob);

        let m = m_prime(LABEL, VECTOR_MESSAGE);
        let vk = VerifyingKey::<MlDsa44>::decode(pk.try_into().unwrap());
        assert!(vk.verify_with_context(&m, LABEL, &MlSignature::try_from(msig).unwrap()));
        let ed = ed25519_dalek::VerifyingKey::from_bytes(ed_pk.try_into().unwrap()).unwrap();
        ed.verify_strict(&m, &ed25519_dalek::Signature::from_slice(esig).unwrap()).unwrap();

        signature::Verifier::verify(&key, VECTOR_MESSAGE, &sig).unwrap();
        assert!(signature::Verifier::verify(&key, b"other", &sig).is_err());
    }

    /// The same for ssh-mldsa87-p384, from what the HEM gives: a compressed
    /// point, and r and s of 48 bytes each.
    #[test]
    fn draft_vector_mldsa87_p384() {
        use ml_dsa::{MlDsa87, Signature as MlSignature, VerifyingKey};
        use p384::ecdsa::signature::Verifier as _;

        let blob = include_bytes!("../tests/vectors/ssh-mldsa87-p384.pub.bin");
        let (pk, q) = string(string(blob).1).0.split_at(MLDSA87_PK);
        let ec = p384::PublicKey::from_sec1_bytes(string(q).0).unwrap();
        let key = public_key_p384(pk, ec.to_sec1_point(true).as_bytes()).unwrap();
        assert_eq!(PublicKey::new(key.clone(), "").to_bytes().unwrap(), blob);

        let blob = include_bytes!("../tests/vectors/ssh-mldsa87-p384.sig.bin");
        let (msig, rest) = string(string(blob).1).0.split_at(MLDSA87_SIG);
        let (r, rest) = string(rest);
        let mut rs = [0u8; P384_SIG];
        for (n, end) in [(r, 48), (string(rest).0, 96)] {
            let n = n.strip_prefix(&[0]).unwrap_or(n);
            rs[end - n.len()..end].copy_from_slice(n);
        }
        let sig = signature_p384(msig, &rs).unwrap();
        assert_eq!(ssh_key::encoding::Encode::encode_vec(&sig).unwrap(), blob);

        let m = m_prime(LABEL_P384, VECTOR_MESSAGE);
        let vk = VerifyingKey::<MlDsa87>::decode(pk.try_into().unwrap());
        assert!(vk.verify_with_context(&m, LABEL_P384, &MlSignature::try_from(msig).unwrap()));
        let ec = p384::ecdsa::VerifyingKey::from(&ec);
        ec.verify(&m, &p384::ecdsa::Signature::from_slice(&rs).unwrap()).unwrap(); // SHA-384

        signature::Verifier::verify(&key, VECTOR_MESSAGE, &sig).unwrap();
        assert!(signature::Verifier::verify(&key, b"other", &sig).is_err());
    }
}
