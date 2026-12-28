# Test vectors

The example public keys and signatures of
[draft-ietf-sshm-composite-sigs-04](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-04)
("Example keys and signatures"), as the raw SSH blobs of its hex dumps.

- `<algorithm>.pub.bin`: the public key
- `<algorithm>.sig.bin`: the signature over
  `Was I sleeping, while the others suffered?`

Used by the tests in `src/composite.rs`. The draft's private keys are not
here: the HEM does not import SSH keys, so the vectors check the agent's side
only - the key and signature formats and the message both halves sign.
