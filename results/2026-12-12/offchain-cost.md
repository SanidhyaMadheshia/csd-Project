# Off-chain cost analysis (supervisor point 7)

## What is measured

| N | off-chain ML-DSA verify per op (ms) | binding-circuit Groth16 prove per batch (ms) | end-to-end per op, A3 (ms) | peak heap, A3 (MiB) |
|---:|---:|---:|---:|---:|
| 1 | 0.041 | 33.52 | 53.175 | 0.6 |
| 2 | 0.037 | 29.95 | 23.707 | 0.6 |
| 4 | 0.037 | 30.03 | 12.031 | 0.7 |
| 8 | 0.035 | 29.23 | 5.884 | 0.9 |
| 16 | 0.037 | 31.66 | 3.229 | 1.2 |
| 32 | 0.038 | 32.08 | 1.714 | 1.8 |
| 64 | 0.037 | 30.82 | 0.897 | 3.0 |
| 128 | 0.038 | 30.71 | 0.524 | 5.5 |
| 256 | 0.036 | 32.25 | 0.334 | 10.3 |

These are the only off-chain costs this prototype actually incurs. Proving ML-DSA *inside* a zkVM is not implemented, so its cost is evaluated below as a parameter, not measured.

## Projected cost of a sound proof

Assumptions (all explicit): prover at $1.006/h (AWS g5.xlarge on-demand (1x A10G), us-east-1 list price, AWS price list of 2026-11-14); ETH = $3000; proving time scales linearly with the number of signatures (no parallelism credited). The per-sig times include 12.4 s, the earlier draft's projection for RISC Zero; it is **not** a measurement.

Gas saved per op = native ML-DSA verification (1,248,996 gas; executed verifier, mean of 100 signatures, `results/native-baseline-packed/baseline.csv`) − measured A3 gas/op at N. Off-chain $ per op = t_sig × price/3600.

### Gas price 1 gwei

| t_sig (s) | prover $/op | net saving $/op, N=1 | net saving $/op, N=2 | net saving $/op, N=4 | net saving $/op, N=8 | net saving $/op, N=16 | net saving $/op, N=32 | net saving $/op, N=64 | net saving $/op, N=128 | net saving $/op, N=256 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.00028 | 2.9928 | 3.3561 | 3.5377 | 3.6285 | 3.6740 | 3.6967 | 3.7080 | 3.7137 | 3.7165 |
| 5 | 0.00140 | 2.9917 | 3.3550 | 3.5366 | 3.6274 | 3.6728 | 3.6955 | 3.7069 | 3.7126 | 3.7154 |
| 12.4 | 0.00347 | 2.9896 | 3.3529 | 3.5345 | 3.6254 | 3.6708 | 3.6935 | 3.7048 | 3.7105 | 3.7133 |
| 30 | 0.00838 | 2.9847 | 3.3480 | 3.5296 | 3.6204 | 3.6659 | 3.6886 | 3.6999 | 3.7056 | 3.7084 |
| 60 | 0.01677 | 2.9763 | 3.3396 | 3.5212 | 3.6121 | 3.6575 | 3.6802 | 3.6915 | 3.6972 | 3.7000 |

### Gas price 10 gwei

| t_sig (s) | prover $/op | net saving $/op, N=1 | net saving $/op, N=2 | net saving $/op, N=4 | net saving $/op, N=8 | net saving $/op, N=16 | net saving $/op, N=32 | net saving $/op, N=64 | net saving $/op, N=128 | net saving $/op, N=256 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.00028 | 29.9307 | 33.5635 | 35.3798 | 36.2880 | 36.7421 | 36.9691 | 37.0827 | 37.1394 | 37.1678 |
| 5 | 0.00140 | 29.9296 | 33.5623 | 35.3786 | 36.2869 | 36.7410 | 36.9680 | 37.0816 | 37.1383 | 37.1667 |
| 12.4 | 0.00347 | 29.9275 | 33.5603 | 35.3766 | 36.2848 | 36.7389 | 36.9660 | 37.0795 | 37.1362 | 37.1646 |
| 30 | 0.00838 | 29.9226 | 33.5554 | 35.3717 | 36.2799 | 36.7340 | 36.9610 | 37.0746 | 37.1313 | 37.1597 |
| 60 | 0.01677 | 29.9142 | 33.5470 | 35.3633 | 36.2715 | 36.7256 | 36.9527 | 37.0662 | 37.1229 | 37.1513 |

### Gas price 50 gwei

| t_sig (s) | prover $/op | net saving $/op, N=1 | net saving $/op, N=2 | net saving $/op, N=4 | net saving $/op, N=8 | net saving $/op, N=16 | net saving $/op, N=32 | net saving $/op, N=64 | net saving $/op, N=128 | net saving $/op, N=256 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.00028 | 149.6545 | 167.8184 | 176.8999 | 181.4411 | 183.7116 | 184.8468 | 185.4145 | 185.6983 | 185.8401 |
| 5 | 0.00140 | 149.6534 | 167.8173 | 176.8988 | 181.4400 | 183.7105 | 184.8457 | 185.4134 | 185.6972 | 185.8390 |
| 12.4 | 0.00347 | 149.6513 | 167.8153 | 176.8968 | 181.4379 | 183.7085 | 184.8436 | 185.4113 | 185.6951 | 185.8370 |
| 30 | 0.00838 | 149.6464 | 167.8103 | 176.8918 | 181.4330 | 183.7035 | 184.8387 | 185.4064 | 185.6902 | 185.8320 |
| 60 | 0.01677 | 149.6380 | 167.8019 | 176.8835 | 181.4246 | 183.6952 | 184.8303 | 185.3980 | 185.6818 | 185.8237 |

A positive value means the off-chain proof costs less than the gas it saves. The break-even proving time per signature is t* = gas_saved × gas_price × ETH / (price/3600).

| gas price (gwei) | break-even t_sig at N=1 (s) | at largest N (s) |
|---:|---:|---:|
| 1 | 10711 | 13301 |
| 10 | 107109 | 133007 |
| 50 | 535544 | 665035 |

## Latency

With a sound zkVM proof, end-to-end latency per batch is at least N × t_sig on one prover (plus the Groth16 wrap), so batching lowers *gas* per op but not *latency*; only parallel provers lower wall-clock time.

With the binding circuit used today, the measured A3 end-to-end time splits as follows. "Other" is everything not timed separately: bundler validation and bookkeeping, hashing, the native-gas cost model evaluated for every signature, the pre-submission gas simulation of the wallet transaction, and state commit.

| N | end-to-end (ms) | ML-DSA verify | Groth16 prove (binding circuit) | EVM exec | other |
|---:|---:|---:|---:|---:|---:|
| 1 | 53.18 | 0% | 63% | 18% | 19% |
| 2 | 47.41 | 0% | 63% | 18% | 19% |
| 4 | 48.13 | 0% | 62% | 18% | 20% |
| 8 | 47.07 | 1% | 62% | 17% | 20% |
| 16 | 51.67 | 1% | 61% | 17% | 21% |
| 32 | 54.84 | 2% | 58% | 16% | 23% |
| 64 | 57.43 | 4% | 54% | 16% | 27% |
| 128 | 67.12 | 7% | 46% | 14% | 33% |
| 256 | 85.46 | 11% | 38% | 11% | 40% |
