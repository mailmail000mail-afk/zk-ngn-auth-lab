# Recorded results

The repository contains results produced in the reference environment on
2026-07-13. Re-run the commands because timing values depend on hardware,
operating system and interpreter.

Reference run (`CPython 3.12.13`, Linux x86_64, 200 iterations, 20 warm-up
iterations):

| Operation | Mean, ms | Median, ms | p95, ms |
|---|---:|---:|---:|
| ZKP proof generation | 5.255693 | 5.236596 | 5.406873 |
| ZKP verification | 10.486089 | 10.451283 | 10.724891 |
| ZKP end-to-end local flow | 16.110717 | 15.889200 | 17.037905 |
| HMAC response | 0.012312 | 0.011522 | 0.018508 |
| HMAC verification | 0.003585 | 0.003345 | 0.004537 |

The serialized authentication message was 746 bytes for ZKP and 312 bytes for
the HMAC baseline. The binary cryptographic response was 288 bytes for ZKP
(256-byte commitment and 32-byte response) versus 32 bytes for HMAC.

All eight positive/negative scenarios passed. The separate unit-test run
contains 16 passing tests, including the loopback HTTP client/server flow.

Files:

- `benchmark.json` — complete timing, payload and environment record;
- `benchmark.csv` — timing table for analysis;
- `attacks.json` — expected and observed security-scenario verdicts;
- `tests.txt` — unit-test log.

