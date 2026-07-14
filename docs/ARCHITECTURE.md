# Architecture and 3GPP integration model

The stand models an additional, slice-specific authentication step after primary
5G authentication. In a standards-oriented deployment, EAP messages can be
relayed among UE, AMF/NSSAAF and a slice AAA server. This repository does not
implement those interfaces; it isolates the proof mechanism and a loopback HTTP
transport for repeatable experiments.

Logical roles:

- **UE / prover** stores a master seed and derives a distinct scalar and
  pseudonym for each network/slice realm.
- **Enrollment authority** binds the public key to an entitlement during a
  trusted provisioning phase. The prototype represents this as a public
  registry file.
- **AAA-S / verifier** stores only the public key and realm, issues a 256-bit
  one-time nonce, verifies a context-bound proof and consumes the challenge.
- **Policy decision point** may use the accept/reject verdict as one input to
  slice authorization. It is outside the cryptographic prototype.

Proof context includes the serving network name, S-NSSAI-like slice identifier,
service, verifier audience and requested action. A proof copied to another slice
or altered service no longer verifies. Pairwise public keys reduce correlation
between slices, but do not provide unlinkability within a slice and do not hide
metadata from the enrollment authority.

