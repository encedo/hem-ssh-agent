# Post-quantum SSH signatures: OpenSSH, the HEM and hem-ssh-agent

First written 2026-12-15, updated 2026-12-28. Sources: the OpenSSH code
(openssh-portable master `ce62007`, 2026-12-15, version 10.6+), the HEM API
reference and firmware, and the agent's code.

## Summary

It works, and the firmware needed no change. OpenSSH has two hybrid
(composite) key types:

| Type | Status in OpenSSH |
|---|---|
| `ssh-mldsa44-ed25519` | In the default lists since 10.6; under the name `ssh-mldsa44-ed25519@openssh.com` in 10.4 and 10.5. |
| `ssh-mldsa87-p384` | Added 2026-12-05, in the default lists since 2026-12-07; released in 10.7. |

Both are **two independent keys** that sign the same short digest. The agent
keeps such a pair in the HEM (ML-DSA and Ed25519, or ML-DSA and ECDSA P-384)
and serves it as one SSH key. Each signature costs two HEM calls.

Key exchange (`mlkem768x25519-sha256`, the default since OpenSSH 10.0)
happens between ssh and sshd. The agent and the HEM take no part in it.

**Status:** `ssh-mldsa44-ed25519` is implemented. Logins and git signing work
end to end against OpenSSH 10.5 and 10.6 (see "Implementation" below).
`ssh-mldsa87-p384` is implemented too (2026-12-28), from `ssh-mldsa-ecdsa.c` of
10.7; its signatures verify with ssh-key's own verifier. A login to an
OpenSSH 10.7 sshd works (2026-12-28), with a small Go client carrying the
agent's signature and with the 10.7 `ssh` client itself (2026-12-30).

## What OpenSSH has (from the code)

- Files `ssh-mldsa-eddsa.c` and `ssh-mldsa-ecdsa.c`. Both implement
  `draft-ietf-sshm-composite-sigs-01` with the combiner of
  `draft-ietf-lamps-pq-composite-sigs-18`.
- The default lists in `myproposal.h` (`KEX_DEFAULT_PK_ALG`: host and user
  keys) put both types **first**, `-cert` certificates included. Both are also
  in the CA algorithms (`SSH_ALLOWED_CA_SIGALGS`).
- `ssh-keygen -t mldsa44-ed25519 | mldsa87-p384`; default files
  `~/.ssh/id_mldsa44_ed25519` and `id_mldsa87_p384`. `ssh-add` and ssh-agent
  handle them as any other type.
- `sshsig` (git commit signing with SSH keys) covers these types in its tests.
- Built when `USE_MLDSA` is on, which it is with a C99 compiler (VLAs): the
  usual macOS and Linux builds have it.
- Names:
  - 10.4 and 10.5: `ssh-mldsa44-ed25519@openssh.com`, off by default.
  - 10.6: `ssh-mldsa44-ed25519`, no suffix (OpenSSH commit `27eaaf0`,
    2026-09-02, the IANA codepoint). The format did not change, only the name.
  - The draft is still a draft and has changed once already.

## Format: ssh-mldsa44-ed25519

| Part | Content |
|---|---|
| Public key | `string "ssh-mldsa44-ed25519"`, `string (mldsa44_pk[1312] ‖ ed25519_pk[32])`: 1344 bytes in one string, ML-DSA first |
| Signature | `string "ssh-mldsa44-ed25519"`, `string (mldsa44_sig[2420] ‖ ed25519_sig[64])`: 2484 bytes, no inner lengths |
| OpenSSH private key | two 32-byte seeds, `mldsa_seed ‖ ed25519_seed`: independent keys |

What is signed (`ssh_mldsa_composite_m_prime`):

```
M' = "CompositeAlgorithmSignatures2025"   (32 bytes, prefix)
   ‖ "COMPSIG-MLDSA44-Ed25519-SHA512"     (30 bytes, label)
   ‖ 0x00                                 (ctx length; SSH's ctx is empty)
   ‖ SHA-512(M)                           (64 bytes, M = the data ssh signs)
```

127 bytes in all.

- ML-DSA-44: **pure ML-DSA** over `M'` with the FIPS 204 context
  `ctx = "COMPSIG-MLDSA44-Ed25519-SHA512"` (30 bytes). Hedged (randomised)
  signing; verification does not care.
- Ed25519: plain Ed25519 over `M'`.
- A verifier checks both signatures; both must hold.

## Format: ssh-mldsa87-p384

| Part | Content |
|---|---|
| Public key | `string "ssh-mldsa87-p384"`, `string (mldsa87_pk[2592] ‖ string(P-384 EC point, uncompressed, 97 bytes))` |
| Signature | `string "ssh-mldsa87-p384"`, `string (mldsa87_sig[4627] ‖ mpint r ‖ mpint s)` |

- `M'` as above with the label `"COMPSIG-MLDSA87-ECDSA-P384-SHA512"`
  (33 bytes), 130 bytes in all.
- ML-DSA-87: pure, `ctx` = that label.
- ECDSA P-384: SHA-384 of `M'`.

## How it fits the HEM

| Need | HEM | Verdict |
|---|---|---|
| ML-DSA-44 / ML-DSA-87 keys | `keymgmt/create` with type `MLDSA44` / `MLDSA87`; `get` returns the raw public key, 1312 / 2592 bytes | ready |
| Ed25519 | already used by the agent | ready |
| ECDSA P-384 | type `SECP384R1`, `exdsa/sign` with `SHA384WithECDSA` | ready; the HEM gives the public key **compressed** (49 bytes), so the agent expands it to 97; the HEM's signature is raw `r‖s` (DEV-484), the agent turns it into two `mpint`s |
| Pure ML-DSA with `ctx` | `pqc/mldsa/sign`: `ctx` 1..255 bytes, `msg` up to 2048 bytes | ready: `M'` is 127 / 130 bytes, the label 30 / 33. The `ML-DSA-mu` and `HashML-DSA` modes are not needed |
| Scopes | `keymgmt:use:<KID>` per key, up to 8 scopes per token | one hybrid key is two KIDs, so at most 4 per token (fewer beside Ed25519 keys) |
| Phone approval | one token covers both KIDs | one approval for both signatures |
| Simulator (hem-playground) | has ML-DSA (`server/sim/mldsa-ext.mjs`) | tests without a device |

Timing: an ML-DSA signature on the HEM's microcontroller takes longer than an
Ed25519 one. Not measured on a device yet; it has to be, on the PPA, before
anyone promises logins as fast as Ed25519 ones. Against the simulator a login
takes about 0.4 s.

## Implementation (ssh-mldsa44-ed25519)

- **hem-sdk-rust:** `mldsa_sign` / `mldsa_verify` (`pqc/mldsa/sign|verify`),
  as hem-sdk-js has them.
- **SSH encoding:** `ssh-key` 0.6 refused algorithm names without an `@`
  (`AlgorithmName::new`), so the 10.6 name could not even be decoded. The
  agent uses `ssh-agent-lib` main (`5553eaa`, 2026-12-14, not yet released)
  with `ssh-key` 0.7, whose `mldsa` feature knows the type
  (`KeyData::MlDsa44Ed25519`) and has its own composite verifier, tested
  against OpenSSH's vectors. Rust 1.88 or later.
- **Agent** (`src/composite.rs`): a `[[key]]` with `kid` (MLDSA44) and `kid2`
  (its own new Ed25519 key). The agent computes `M'`, the HEM signs it twice
  (ML-DSA-44 with `ctx` = the label, then Ed25519), the agent joins the two.
  One token carries both `keymgmt:use` scopes.
- **Both names** (dropped 2026-12-30: OpenSSH 10.4 / 10.5 are no longer
  supported, only the 10.6 name is served): the agent lists each such key twice, under the 10.6 name and
  under the 10.4/10.5 one. OpenSSH skips key types it does not know
  (`authfd.c`), so every client finds the one it knows; the signature carries
  the name the client asked with.
- **Window:** creates the pair (the Ed25519 half first, then the ML-DSA-44 key
  naming it, then the half's link back), lists, edits and deletes it, and copies
  its public key under either name. The lines used on the computer itself (git
  `allowed_signers`, a `.pub` file, the fingerprint) take the name the local
  OpenSSH knows (`ssh -V`).
- **Descriptions in the HEM:** `ETSSSH/<kid of the half>:<label>` on the
  ML-DSA-44 key, `ETSSSHsub:<kid of the ML-DSA-44 key>` on the half (README,
  "The HEM's SSH keys").

Tested:

- `composite_key_signs` (live, simulator): both signatures verify with
  independent libraries (RustCrypto `ml-dsa`, `ed25519-dalek`), as OpenSSH
  checks them, and with `ssh-key` 0.7's verifier.
- OpenSSH 10.5 (macOS): sshd with `PubkeyAcceptedAlgorithms
  ssh-mldsa44-ed25519@openssh.com` logs "Accepted publickey ...
  MLDSA44-ED25519"; `ssh-keygen -Y sign` / `-Y verify` (git) pass.
- OpenSSH 10.6p2 (built from source on Ubuntu): client and server 10.6, the
  agent reached through agent forwarding; the server logs "Accepted publickey
  ... MLDSA44-ED25519" under the 10.6 name.

## Limits and risks

- **Compatibility:** client and server both need OpenSSH 10.4 or later, with
  the same name: a 10.5 client and a 10.6 server do not agree on it. Ubuntu
  26.04 ships 10.2; Debian testing and Fedora 45 have 10.6. Hosting services
  (GitHub, GitLab) were not checked. Until then an Ed25519 key stays beside the
  post-quantum one.
- **Draft:** the format changed its name once and may change again.
- **Token limit:** 8 scopes, so at most 4 hybrid keys at a time.
- **Security:** the hybrid holds while either component holds: a forger has to
  break both. The pair's Ed25519 key must not be used anywhere else (the draft
  forbids reusing component key material), so a pair always gets a **new**
  Ed25519 key, never an existing SSH key.

## Still open

- Signing time of ML-DSA-44 and ML-DSA-87 on the PPA and the EPA.
- Hosting services: GitHub, GitLab.
- `ssh-mldsa87-p384`: a login with the `ssh` client of OpenSSH 10.7 or later.
- Moving off `ssh-agent-lib` main once it has a release.
