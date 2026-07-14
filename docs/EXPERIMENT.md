# Experiment protocol

## Research question

Can a verifier at a 5G/6G network-slice boundary authenticate possession of a
subscriber-side secret without storing that secret and without receiving it,
while rejecting replay and context-substitution attempts with acceptable
laboratory overhead?

## Compared mechanisms

1. Schnorr proof of knowledge over the RFC 5114 2048/256 prime-order subgroup.
2. The same proof made non-interactive relative to a verifier nonce by the
   Fiat-Shamir transformation with SHA-256.
3. HMAC-SHA-256 challenge-response as a shared-secret performance baseline.

## Metrics

- proof/response generation time;
- verification time;
- end-to-end local flow time;
- JSON and binary payload size;
- secret material retained by the verifier;
- result of honest, wrong-secret, tampered-context, replay, forgery and
  cross-slice scenarios.

## Reproduction

```bash
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
zk-ngn-auth attacks --output results/attacks.json
zk-ngn-auth benchmark --iterations 200 \
  --output results/benchmark.json --csv results/benchmark.csv
```

Timing values are environment-dependent. Security-scenario verdicts are the
functional result; timing distributions are descriptive laboratory measurements,
not a carrier-grade capacity claim.

