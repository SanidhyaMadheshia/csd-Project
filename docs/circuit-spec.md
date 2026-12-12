# Groth16 Receipt Circuit and Replay Protection: Precise Specification

This document says exactly what the implemented proof system proves, what it does not prove, and how replays are prevented. It answers supervisor points 1 and 2. Source of truth: `crates/evm/src/groth16.rs` (circuit), `crates/evm/src/verifier.rs` (on-chain verifier), `crates/evm/src/wallet.rs` (wallet / EntryPoint), `crates/bundler/src/lib.rs` (off-chain validation).

## 1. Summary

| Question | Answer |
|---|---|
| Is ML-DSA verification proven inside the zk system? | **No.** The bundler verifies ML-DSA-44 (FIPS 204) natively, off-chain. |
| What does the Groth16 proof prove? | Only that the prover chose to authorise a specific 32-byte batch digest for a specific program id. The relation has no secret witness. |
| Does the batch proof prove each signature in the batch? | **No.** It binds one 32-byte digest of the ordered op hashes. The signatures are not an input of the circuit; the bundler checks each one before batching (§4). |
| Who can create a valid proof? | Anyone who holds the proving key. In Groth16 the proving key is public. |
| What is the on-chain guarantee, then? | The wallet enforces **on-chain** that each op names a registered (sender, key hash) pair, carries the next nonce, and is covered by the proof. No op can execute twice. Whether the key's owner *signed* the op is checked **only off-chain**, by the bundler (trusted). |
| What would make the guarantee trustless? | Proving ML-DSA verification inside a zkVM (relation R_ML-DSA, §6). This is future work: [future-work-zkvm-linux.md](future-work-zkvm-linux.md). |

## 2. The implemented relation R_cur

Curve and field: BN254, scalar field 𝔽_r, with r = 21888242871839275222246405745257275088548364400416034343698204186575808495617.

**Public inputs** (5 field elements, in this order):

| # | Name | Encoding |
|---|---|---|
| x₁ | d_hi | the high 16 bytes of the batch digest d, as a big-endian integer (< 2¹²⁸) |
| x₂ | d_lo | the low 16 bytes of d |
| x₃ | p_hi | the high 16 bytes of p = keccak256("qevm.mldsa.verify") |
| x₄ | p_lo | the low 16 bytes of p |
| x₅ | v | validity flag; must equal 1 |

The two limbs are both below 2¹²⁸ < r, so the encoding (d, p) ↦ (x₁…x₄) is injective.

**Witness:** w = (s₁, …, s₅) ∈ 𝔽_r⁵.

**Relation:**

  R_cur = { (x, w) : sᵢ = xᵢ · xᵢ for i = 1..5, and x₅ · 1 = 1 }

**Size:** 6 R1CS constraints, 5 public inputs (plus the constant 1), 5 witness variables.

**Why five public inputs.** They are the statement the wallet needs the proof to be about:
- d must be public because the wallet computes it itself, from the ops it is about to execute. One keccak-256 value does not fit in one field element (r ≈ 2²⁵⁴ < 2²⁵⁶), and reducing it mod r would let two digests collide, so it is split into two 128-bit limbs.
- p says *which check the prover claims to have run*, so a proof made for another program is not accepted. It also takes two limbs. In a zkVM design this slot holds the guest program's image ID.
- v is the claimed result. The wallet always passes 1.

The number and order of these inputs is also the interface a zkVM receipt would use, which is why the on-chain part can stay the same later.

**Why the squares sᵢ = xᵢ².** They have no security purpose. A circuit needs some constraint on each input, and squaring is the cheapest one that uses a witness variable. sᵢ is not secret, is not derived from a signature, and can be computed by anyone from xᵢ. Removing the five squares would leave the guarantee in §3 unchanged, because the binding to x comes from the IC terms of the verifying key (the arkworks setup adds an input-consistency term for every public input on its own).

**So how does this establish that the ML-DSA result is correct? It does not.** Neither pk, nor σ, nor any intermediate value of ML-DSA verification appears in x or w. The constraint v = 1 only fixes the *claim* "valid"; the circuit has no way to contradict it. The result is correct only if the party running the prover ran FIPS 204 verification honestly first, as our bundler does.

**Setup:** circuit-specific Groth16 setup (`ark-groth16` 0.4.0), single-party and deterministic from the seed `0x5145564d`. Development only: the seed fixes the toxic waste, so anyone who knows the seed can also *simulate* proofs. A production deployment would need a multi-party ceremony, and that still would not fix §3.

**Verifier contract** (`verifier.rs`, hand-assembled EVM bytecode with the verifying key embedded):
1. require `calldatasize == 416` and every public input < r;
2. vk_x = IC₀ + Σ xᵢ·ICᵢ, using precompiles 0x07 (ecMul) and 0x06 (ecAdd);
3. require e(−A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) = 1, using precompile 0x08 (pairing; checks that points are on the curve and in the subgroup).

Calldata is A (64) ‖ B (128) ‖ C (64) ‖ 5 × 32 = 416 bytes. The off-chain verifier (arkworks) performs the same on-curve and subgroup checks.

## 3. What R_cur guarantees, and what it does not

**Guaranteed (by Groth16 knowledge soundness):** a valid proof is bound to its exact public inputs (d, p, v = 1). A proof made for one digest does not verify for any other digest or program id. The binding comes from the IC terms of the verifying key. The squaring constraints add nothing to it; they only give every input a constraint.

Put as one sentence: **the proof shows that someone holding the proving key made a proof for exactly this digest and program id; it does not show who, or that any signature was valid.** It works as an integrity tag on the batch, not as an authentication of the users.

**Not guaranteed:**
- *Any ML-DSA signature was checked.* For every x with x₅ = 1 the witness sᵢ = xᵢ² exists and can be computed from x alone. So anyone with the public proving key can prove any digest. The negative-control test `soundness_gap_trivial_circuit_accepts_unverified_statement` (`crates/evm/tests/wallet.rs`, and case 45 of `results/security.md`) shows a wallet accepting a registered account's op that was never signed.
- *Protection against a malicious submitter who changes the batch.* An old proof does not cover an edited op, but the proving key is public, so the attacker can simply prove the edited batch again. Test: `soundness_gap_edited_op_with_a_new_proof_is_accepted`. The wallet also does not restrict who may call it.
- *Zero knowledge has any role.* There is nothing secret to hide.
- *Uniqueness of proof bytes.* Groth16 proofs can be re-randomised: `Groth16Keys::rerandomize` produces different bytes for the same statement. Replay protection therefore cannot rely on proof bytes (see §5).

**Why the on-chain gas figure is still meaningful:** Groth16 verification cost depends on the number of public inputs (one ecMul and one ecAdd each, plus a fixed 4-pair pairing), not on circuit size. A zkVM receipt wrapped in Groth16 with the same 5-input interface would cost the same on-chain. The *proving* cost would not be comparable at all (§6).

**Trust model today:**

| Property | Enforced by | Trusted party |
|---|---|---|
| ML-DSA signature over opHash is valid | bundler, off-chain (`pqcrypto-mldsa` 0.1.2, FIPS 204) | bundler |
| The op names the key registered for its sender | wallet on-chain (`pk[sender] == keccak(pk)`), and bundler | none |
| The owner of that key approved the op | bundler, off-chain (same check as the first row) | bundler |
| No op executes twice; ops run in nonce order | wallet on-chain (nonce), and bundler | none |
| The executed batch is exactly the batch the proof was made for | wallet on-chain (recomputes the digest) + Groth16 verifier | setup |
| The batch the proof was made for is the one the users signed | bundler | bundler (the proving key is public, so anyone can prove another batch) |

## 4. Operation hash and batch statement

The user signs opHash with ML-DSA-44 (FIPS 204 pure mode, empty context string):

  opHash = keccak256( TAG ‖ chain_id ‖ wallet ‖ sender ‖ nonce ‖ keccak256(call_data) ‖ keccak256(pk) )

Each field is one 32-byte word (addresses and integers are left-padded), and TAG = keccak256("QEVM_USEROP_V1"). It is defined once, in `qevm_evm::wallet::user_op_hash`. The wallet recomputes exactly this preimage on-chain, using `CHAINID` and `ADDRESS` for the first two fields.

The batch statement is d = keccak256(opHash₁ ‖ … ‖ opHash_N), with fixed 32-byte items in batch order. A single-op receipt uses N = 1.

**How one batch is processed, and what is checked per op:**

| Step | Where | Per op or per batch | Code |
|---|---|---|---|
| 1. Chain id, wallet address, registered key, unseen (sender, nonce), next nonce | bundler | per op | `Bundler::validate` in `crates/bundler/src/lib.rs` |
| 2. ML-DSA-44.Verify(pkᵢ, opHashᵢ, σᵢ); on failure the op is dropped and never enters a batch | bundler, native Rust | **per op** | `check_signature_sync` in `crates/zkvm/src/lib.rs` |
| 3. d = keccak256(opHash₁ ‖ … ‖ opHash_N), then one Groth16 proof for (d, p, 1) | bundler | per batch | `authorize_batch` in `crates/zkvm/src/lib.rs` |
| 4. Registered key and nonce check, nonce + 1, opHashᵢ recomputed from the record | wallet, on-chain | per op | `wallet_runtime` in `crates/evm/src/wallet.rs` |
| 5. d recomputed from the opHashᵢ of step 4, then the Groth16 check | wallet, on-chain | per batch | same |

The signatures σᵢ are used in step 2 and then discarded. They are not sent on-chain and are not inputs of the proof, so no later step can tell whether step 2 was done. The same step 2 is the only place where one bad signature in a batch is found.

**How the batch is protected.** Because the wallet derives d from the records it executes, a batch that was altered in transit (reordered, shortened, extended, edited) no longer matches its proof and the whole transaction reverts (cases S29–S34). This protects an honest bundler's batch against changes by others *who reuse its proof*. It does not stop someone who makes a new proof (§3).

## 5. How replay is prevented

**Short answer: nonce consumption is enforced by the wallet contract on-chain. The bundler's local record is only an early filter, and security does not depend on it.** Cases S27 and S28 send transactions straight to the contract, without a bundler, and S25 uses a new bundler with empty storage.

Four layers. Each one is tested; case n below is row S*n* of `results/security.md`.

1. **Statement binding (cryptographic).** The proof is tied to d, and d to each opHash. Changing any field of any op, or reordering, dropping, adding or duplicating ops, changes d, so that proof no longer verifies. (Duplicating an op is already stopped by its nonce, case 32. Making a *new* proof for the changed batch is possible, §3.) Cases 29–34 (altered batch) and 40–43 (proof for a different statement); off-chain, an op edited after signing fails its ML-DSA check or validation (cases 13–18).
2. **Cross-chain (domain).** `chain_id` is in opHash, and the wallet fills it from `CHAINID`. A proof made for another chain id is rejected (case 42); so is an op whose chain id was edited (case 15).
3. **Cross-contract (domain).** The wallet address is in opHash, and the wallet fills it from `ADDRESS`. Ops for another wallet, including the ablation's attestation wallet, are rejected (cases 16, 43).
4. **Same-op replay (state).** For each op the wallet requires `nonce[sender] == nonce` and then stores `nonce + 1`. If any op in the batch fails, the transaction reverts, rolling back every nonce update in the batch. Resending the same transaction, or the same ops with a re-randomised proof, is therefore rejected (cases 26–28). Layer 1 cannot stop this, because a re-randomised proof is a different, equally valid proof for the same statement. Even a completely new proof for an executed op is rejected (`fresh_proof_cannot_replay_an_executed_op`), so this layer also holds against an attacker who has the proving key.

The on-chain sequence for one op is: `SLOAD nonce[sender]` → compare with the op's nonce → `SSTORE nonce + 1` → recompute opHash and d → verify the proof → success, or `REVERT`, which undoes the `SSTORE`. After success the stored nonce is larger than the op's nonce for ever, so the same op can never pass the comparison again.

What this layer does not cover: an attacker with the proving key could submit the same call data as a *new* op under the next nonce. That is a forged op, not a replay, and is the gap of §3.

In the prototype, accounts are registered by writing the wallet's storage directly (`LocalChain::register_account`), standing in for the account's deployment transaction. Nonce updates are real contract execution.

Off-chain, the bundler applies the same rules early, so invalid ops never reach a batch:
- `(sender, nonce)` is remembered permanently (`InMemoryStorage::seen_nonces`), so an op is rejected again after it has been bundled (cases 22, 24).
- The expected nonce is `wallet.nonce[sender] + pending(sender)`, read from chain state, so even a bundler that lost its mempool rejects an included op (case 25).

**Cost of a rejected proof.** If the proof is invalid, the precompile call fails, and the wallet's verifier call uses up all the gas it was given (about 29M gas in cases 37–39, with a 30M transaction gas limit). The *submitter* pays this, not the user. As in ERC-4337, a bundler must simulate a batch before sending it. Forwarding a fixed gas budget to the verifier would cap the loss; that is a deployment detail.

## 6. Target relation (future work)

  R_ML-DSA = { (x, w) : x = (d, imageID), w = ((pkᵢ, σᵢ, opHashᵢ) for i = 1..N),
               d = keccak256(opHash₁ ‖ … ‖ opHash_N), and for every i:
               ML-DSA-44.Verify(pkᵢ, opHashᵢ, σᵢ) = 1, with keccak256(pkᵢ) committed in opHashᵢ }

This is executed as a RISC Zero or SP1 guest program; the STARK receipt is wrapped in Groth16 and keeps the same 5-input on-chain interface (d split into two limbs, imageID instead of the program id, v = 1). The wallet logic above stays the same. With R_ML-DSA, the negative control in §3 must be *rejected*, and the "bundler" rows of the trust model move to "none" (zkVM soundness plus the setup). Plan, measurements and risks: [future-work-zkvm-linux.md](future-work-zkvm-linux.md).
