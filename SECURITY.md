# Security policy and scope

This repository is a research and teaching stand. It is not a production 5G
authentication implementation, not a certified EAP method, and not a replacement
for 5G-AKA, EAP-AKA', TLS, secure enrollment, or operator key management.

The stand deliberately limits its network transport to loopback. The bootstrap
command creates a synthetic UE credential and separates it from the verifier's
public registry. Do not commit the generated `state/ue_credential.json` file.

Important assumptions and limits:

- secure initial enrollment is outside the prototype's scope;
- Python big-integer operations are not guaranteed to be constant time;
- RFC 5114 group 24 is used for reproducibility, not as a deployment mandate;
- the Schnorr construction is not resistant to a cryptographically relevant
  quantum computer;
- fresh prover randomness is mandatory: reusing an ephemeral scalar exposes the
  long-term secret, as demonstrated by the negative-control test;
- zero knowledge proves possession of a scalar but does not, by itself, establish
  a session key, encrypt traffic, attest device integrity, or prove arbitrary
  hidden attributes.

For a production design, use a reviewed library, an approved algorithm profile,
hardware-protected keys, authenticated enrollment, rate limits, robust audit,
formal protocol analysis, and integration testing with the relevant 3GPP/EAP
components.

