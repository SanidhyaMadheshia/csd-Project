//! Security and correctness evaluation (supervisor point 6).
//!
//! Runs a fixed matrix of attack / malformed-input cases through the real
//! pipeline (bundler + off-chain FIPS 204 verification + wallet on revm) and
//! records expected vs. observed outcomes. The same matrix is asserted by a
//! test and written to `results/security.md` by `qevm-cli security-report`.

use qevm_bundler::{Bundler, BundlerConfig, ProofMode};
use qevm_crypto::{MlDsa44, SignatureScheme, MLDSA44_SIG_LEN};
use qevm_evm::{proof_bytes, wallet_calldata, Groth16Keys, ReceiptStatement, WalletOp, GROTH16_AUTH_LEN};
use qevm_storage::InMemoryStorage;
use qevm_types::{batch_digest_of, Address, PqcPayload, UserOperation, WalletKind};
use qevm_utils::keccak256;
use qevm_zkvm::{LocalZkvmProver, ZkvmConfig, ZkvmProver};
use serde::Serialize;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize)]
pub struct CaseResult {
    /// Stable test id (`S01`..), in execution order.
    pub id: String,
    pub category: &'static str,
    /// Test name.
    pub case: String,
    /// What exactly is submitted.
    pub input: &'static str,
    /// The check that decides the case, by construction of the input. The
    /// bundler reports its reason in `observed`; the wallet only reverts.
    pub check: &'static str,
    /// Where the case is decided: `bundler` (off-chain) or `wallet` (on-chain).
    pub layer: &'static str,
    pub expected: &'static str,
    pub observed: String,
    pub pass: bool,
}

const ACCEPT: &str = "accepted";
const REJECT: &str = "rejected";
/// Expected outcome of the soundness negative control.
pub const GAP: &str = "accepted (documented gap C1)";

struct Env {
    prover: Arc<LocalZkvmProver>,
    bundler: Bundler,
    counter: AtomicU64,
}

struct Account {
    sender: Address,
    pk: Vec<u8>,
    sk: <MlDsa44 as SignatureScheme>::SecretKey,
}

impl Env {
    fn new() -> Self {
        let prover = Arc::new(LocalZkvmProver::new(ZkvmConfig::default()));
        let bundler = Self::bundler_for(&prover);
        Self { prover, bundler, counter: AtomicU64::new(1) }
    }

    fn bundler_for(prover: &Arc<LocalZkvmProver>) -> Bundler {
        Bundler::new(
            BundlerConfig {
                mode: ProofMode::Batch(WalletKind::Groth16),
                reference_receipts: false,
                batch_size: 256,
                ..Default::default()
            },
            Arc::new(InMemoryStorage::new(1024)),
            prover.clone() as Arc<dyn ZkvmProver>,
        )
    }

    fn wallet(&self) -> Address {
        Address::new(self.prover.chain().wallet(WalletKind::Groth16).address)
    }

    fn account(&self) -> Account {
        let (pk, sk) = MlDsa44::keygen().expect("keygen");
        let id = self.counter.fetch_add(1, Ordering::Relaxed);
        let mut a = [0u8; 20];
        a[0] = 0x5e;
        a[12..].copy_from_slice(&id.to_be_bytes());
        let pk = MlDsa44::pk_to_bytes(&pk);
        self.prover.chain().register_account(&a, keccak256(&pk), 0);
        Account { sender: Address::new(a), pk, sk }
    }

    fn unsigned(&self, acc: &Account, nonce: u64) -> UserOperation {
        UserOperation::new(
            self.wallet(),
            acc.sender,
            nonce,
            1,
            b"transfer".to_vec(),
            PqcPayload { public_key: acc.pk.clone(), signature: vec![] },
        )
        .expect("op")
    }

    fn sign(op: &mut UserOperation, sk: &<MlDsa44 as SignatureScheme>::SecretKey) {
        let sig = MlDsa44::sign(op.op_hash().as_bytes(), sk).expect("sign");
        op.pqc_payload.signature = MlDsa44::sig_to_bytes(&sig);
    }

    fn signed(&self, acc: &Account, nonce: u64) -> UserOperation {
        let mut op = self.unsigned(acc, nonce);
        Self::sign(&mut op, &acc.sk);
        op
    }

    async fn submit(&self, op: UserOperation) -> String {
        Self::submit_with(&self.bundler, op).await
    }

    async fn submit_with(bundler: &Bundler, op: UserOperation) -> String {
        let out = bundler.submit_user_operation(op).await.expect("submit");
        match out.rejection {
            None => ACCEPT.to_string(),
            Some(why) => format!("{REJECT}: {why}"),
        }
    }

    /// Bundle everything pending and report whether the wallet accepted it.
    async fn bundle(&self) -> String {
        match self.bundler.bundle_next().await.expect("bundle") {
            None => "nothing to bundle".into(),
            Some(b) => {
                let ok = b.transactions.iter().all(|t| t.inclusion.map(|i| i.committed).unwrap_or(false));
                if ok {
                    format!("{ACCEPT}: included ({} ops)", b.operations.len())
                } else {
                    format!("{REJECT}: wallet reverted")
                }
            }
        }
    }

    fn send(&self, calldata: &[u8]) -> String {
        let chain = self.prover.chain();
        let out = chain.send(chain.wallet(WalletKind::Groth16).address, calldata).expect("tx");
        if out.committed {
            format!("{ACCEPT} (gas {})", out.gas.total)
        } else {
            format!("{REJECT}: wallet reverted (gas {})", out.gas.total)
        }
    }

    fn program(&self) -> [u8; 32] {
        keccak256(ZkvmConfig::default().program_id.as_bytes())
    }

    fn prove_digest(&self, keys: &Groth16Keys, digest: [u8; 32], program: [u8; 32]) -> Vec<u8> {
        keys.prove(&ReceiptStatement { digest, program }, 3).expect("prove")
    }
}

fn outcome(expected: &'static str, observed: &str) -> bool {
    if expected == GAP {
        observed.starts_with(ACCEPT)
    } else {
        observed.starts_with(expected)
    }
}

/// Input and deciding check of every case, in execution order. "Base op" is a
/// correctly signed op of a fresh registered account: chain id 1, the Q-EVM
/// wallet, nonce 0, call data `transfer`.
const DETAILS: [(&str, &str); 45] = [
    ("1 fresh account, 1 correctly signed op, bundled into one wallet tx", "all checks pass"),
    ("8 fresh accounts, 1 correctly signed op each, one wallet tx", "all checks pass"),
    ("64 fresh accounts, 1 correctly signed op each, one wallet tx", "all checks pass"),
    ("base op; signature byte 0 XOR 0x01 (in c~, bytes 0-31)", "FIPS 204 verify"),
    ("base op; signature byte 732 XOR 0x10 (in z, bytes 32-2335)", "FIPS 204 verify"),
    ("base op; signature byte 2336 XOR 0x01 (first byte of the hint h, bytes 2336-2419)", "FIPS 204 verify"),
    ("base op; last 4 signature bytes (cumulative hint counts) set to 60, 10, 70, 80", "FIPS 204 verify (hint decoding)"),
    ("base op; last signature byte removed", "FIPS 204 verify (length)"),
    ("base op; one zero byte appended to the signature", "FIPS 204 verify (length)"),
    ("base op; all 2,420 signature bytes set to 0", "FIPS 204 verify"),
    ("base account's op and public key, signed with a second account's secret key", "FIPS 204 verify"),
    ("base account's key signs the bytes `some other message` instead of opHash", "FIPS 204 verify"),
    ("base op with its original signature; byte 0x01 appended to call_data", "FIPS 204 verify over the recomputed opHash"),
    ("base op with its original signature; nonce 0 changed to 1", "nonce order (runs before the signature check)"),
    ("base op with its original signature; chain_id 1 changed to 2", "chain id (runs before the signature check)"),
    ("base op with its original signature; wallet set to 0x7777..77", "wallet address (runs before the signature check)"),
    ("base op with its original signature; sender replaced by a second registered account", "key binding (runs before the signature check)"),
    ("base op with its original signature; public key replaced by a second account's key", "key binding (runs before the signature check)"),
    ("sender 0xabab..ab, never registered; op correctly signed by a fresh key", "sender registered in the wallet"),
    ("base account as sender; op carries and is correctly signed by an unregistered key", "key binding"),
    ("fresh account, signed op with nonce 0 (call it R)", "all checks pass"),
    ("R submitted a second time while still in the mempool", "bundler's (sender, nonce) record"),
    ("wallet tx for the batch containing R", "all checks pass; nonce 0 -> 1 on-chain"),
    ("R submitted to the same bundler after inclusion", "bundler's (sender, nonce) record"),
    ("R submitted to a new bundler with empty storage, same chain", "on-chain nonce read by the bundler (1, not 0)"),
    ("fresh account, signed op; wallet tx T sent straight to the wallet contract", "all checks pass; nonce 0 -> 1 on-chain"),
    ("the same bytes T sent to the wallet contract again (no bundler involved)", "on-chain nonce"),
    ("T with its proof replaced by a re-randomised, still valid proof of the same digest", "on-chain nonce"),
    ("proof for batch [o1,o2,o3,o4]; records sent as [o2,o1,o3,o4]", "Groth16 verifier (recomputed digest differs)"),
    ("same proof; records [o1,o2,o3]", "Groth16 verifier (recomputed digest differs)"),
    ("same proof; records [o1,o2,o3,o4,o5], o5 signed and valid", "Groth16 verifier (recomputed digest differs)"),
    ("same proof; records [o1,o2,o3,o4,o1]", "on-chain nonce (o1 already consumed in this tx)"),
    ("same proof and 4 records; N field changed from 4 to 5", "calldata length"),
    ("same proof and N = 4; last calldata byte removed", "calldata length"),
    ("same proof; records [o1,o2,o3,o4], unmodified", "all checks pass"),
    ("1 valid op record; 256 proof bytes all 0", "Groth16 verifier (pairing)"),
    ("1 valid op record; proof byte i = 37*i mod 251", "Groth16 verifier (precompile rejects the points)"),
    ("1 valid op record; valid proof with byte 31 (A.x) XOR 0x01", "Groth16 verifier (precompile: point off the curve)"),
    ("1 valid op record; valid proof with byte 255 (C.y) XOR 0x01", "Groth16 verifier (precompile: point off the curve)"),
    ("1 valid op record; correct digest proven under a setup with seed 999", "Groth16 verifier (pairing)"),
    ("1 valid op record; correct digest proven for program id 0x1313..13", "Groth16 verifier (program id is fixed in the wallet)"),
    ("1 valid op record; proof for the same op hashed with chain_id 2", "Groth16 verifier (wallet uses CHAINID)"),
    ("1 valid op record; proof for the same op hashed with wallet 0x4242..42", "Groth16 verifier (wallet uses ADDRESS)"),
    ("1 valid op record with its valid proof", "all checks pass"),
    ("registered account, op with NO signature; digest proven directly with the public proving key", "none: no on-chain check covers the signature"),
];

struct Matrix(Vec<CaseResult>);

impl Matrix {
    fn push(&mut self, category: &'static str, case: impl Into<String>, layer: &'static str, expected: &'static str, observed: String) {
        let pass = outcome(expected, &observed);
        let i = self.0.len();
        let (input, check) = DETAILS.get(i).copied().unwrap_or(("(undocumented)", "(undocumented)"));
        self.0.push(CaseResult { id: format!("S{:02}", i + 1), category, case: case.into(), input, check, layer, expected, observed, pass });
    }
}

/// Run the full matrix.
pub async fn run_security_matrix() -> Vec<CaseResult> {
    let env = Env::new();
    let mut m = Matrix(Vec::new());

    // ---------------------------------------------------------------- valid
    for n in [1usize, 8, 64] {
        let mut sub = Vec::new();
        for _ in 0..n {
            let acc = env.account();
            sub.push(env.submit(env.signed(&acc, 0)).await);
        }
        let all = sub.iter().all(|s| s.starts_with(ACCEPT));
        let included = env.bundle().await;
        let observed = if all { included } else { format!("{REJECT}: submission failed") };
        m.push("valid", format!("{n} valid ops, one batch"), "bundler+wallet", ACCEPT, observed);
    }

    // ------------------------------------------------- invalid signatures
    let acc = env.account();
    let base = env.signed(&acc, 0);
    let other = env.account();
    let sig_cases: Vec<(&str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
        ("bit flip in c~ (challenge hash)", Box::new(|s| s[0] ^= 1)),
        ("bit flip in z (response)", Box::new(|s| s[32 + 700] ^= 0x10)),
        ("bit flip in h (hint positions)", Box::new(|s| s[32 + 2304] ^= 0x01)),
        ("malformed hint counts (non-monotonic)", Box::new(|s| {
            let n = s.len();
            s[n - 4..].copy_from_slice(&[60, 10, 70, 80]);
        })),
        ("truncated signature (2419 bytes)", Box::new(|s| { s.pop(); })),
        ("extended signature (2421 bytes)", Box::new(|s| s.push(0))),
        ("all-zero signature", Box::new(|s| s.iter_mut().for_each(|b| *b = 0))),
    ];
    for (what, mutate) in sig_cases {
        let mut op = base.clone();
        mutate(&mut op.pqc_payload.signature);
        m.push("invalid signature", what, "bundler", REJECT, env.submit(op).await);
    }
    {
        // Signed with another account's key, but carrying this account's pk.
        let mut op = env.unsigned(&acc, 0);
        Env::sign(&mut op, &other.sk);
        m.push("invalid signature", "signed with a different key", "bundler", REJECT, env.submit(op).await);
        // Valid signature, but over a different message.
        let mut op = env.unsigned(&acc, 0);
        let sig = MlDsa44::sign(b"some other message", &acc.sk).expect("sign");
        op.pqc_payload.signature = MlDsa44::sig_to_bytes(&sig);
        m.push("invalid signature", "signature over another message", "bundler", REJECT, env.submit(op).await);
        assert_eq!(base.pqc_payload.signature.len(), MLDSA44_SIG_LEN);
    }

    // ------------------------------------- op modified after signing
    let field_cases: Vec<(&str, Box<dyn Fn(&mut UserOperation)>)> = vec![
        ("call data changed", Box::new(|o| o.call_data.push(1))),
        ("nonce changed", Box::new(|o| o.nonce += 1)),
        ("chain id changed", Box::new(|o| o.chain_id += 1)),
        ("wallet address changed", Box::new(|o| o.wallet = Address::new([0x77; 20]))),
    ];
    for (what, mutate) in field_cases {
        let mut op = base.clone();
        mutate(&mut op);
        m.push("modified op hash", what, "bundler", REJECT, env.submit(op).await);
    }
    {
        let mut op = base.clone();
        op.sender = other.sender; // other's registered key differs from op.pk
        m.push("modified op hash", "sender changed", "bundler", REJECT, env.submit(op).await);
        let mut op = base.clone();
        op.pqc_payload.public_key = other.pk.clone();
        m.push("modified op hash", "public key swapped", "bundler", REJECT, env.submit(op).await);
    }

    // ------------------------------------------------------- key binding
    {
        let (pk, sk) = MlDsa44::keygen().expect("keygen");
        let mut op = UserOperation::new(
            env.wallet(),
            Address::new([0xab; 20]),
            0,
            1,
            b"x".to_vec(),
            PqcPayload { public_key: MlDsa44::pk_to_bytes(&pk), signature: vec![] },
        )
        .expect("op");
        Env::sign(&mut op, &sk);
        m.push("key binding", "unregistered sender (valid signature)", "bundler", REJECT, env.submit(op).await);
        let stranger = MlDsa44::keygen().expect("keygen");
        let mut op = env.unsigned(&acc, 0);
        op.pqc_payload.public_key = MlDsa44::pk_to_bytes(&stranger.0);
        Env::sign(&mut op, &stranger.1);
        m.push("key binding", "registered sender, op signed by an unregistered key", "bundler", REJECT, env.submit(op).await);
    }

    // ------------------------------------------------------------ replay
    {
        let acc = env.account();
        let op = env.signed(&acc, 0);
        m.push("replay", "first submission (control)", "bundler", ACCEPT, env.submit(op.clone()).await);
        m.push("replay", "same op again, before bundling", "bundler", REJECT, env.submit(op.clone()).await);
        let included = env.bundle().await;
        m.push("replay", "bundle the original (control)", "wallet", ACCEPT, included);
        m.push("replay", "same op again, after inclusion", "bundler", REJECT, env.submit(op.clone()).await);
        let fresh = Env::bundler_for(&env.prover);
        m.push(
            "replay",
            "same op to a fresh bundler (mempool state lost)",
            "bundler (reads on-chain nonce)",
            REJECT,
            Env::submit_with(&fresh, op.clone()).await,
        );
        // On-chain: resend the exact wallet transaction / a re-randomised proof.
        let acc = env.account();
        let ops = vec![env.signed(&acc, 0)];
        let batch = env.prover.authorize_batch(&ops, WalletKind::Groth16).await.expect("authorize");
        m.push("replay", "wallet tx (control)", "wallet", ACCEPT, env.send(&batch.wallet_calldata));
        m.push("replay", "identical wallet tx resent", "wallet", REJECT, env.send(&batch.wallet_calldata));
        let keys = env.prover.keys();
        let st = ReceiptStatement { digest: *batch.digest.as_bytes(), program: env.program() };
        let full = qevm_evm::full_calldata(&batch.proof, &st);
        let rerand = keys.rerandomize(&full, 77).expect("rerandomize");
        let records: Vec<WalletOp> = ops.iter().map(UserOperation::to_wallet_op).collect();
        m.push(
            "replay",
            "re-randomised proof (different bytes, same statement)",
            "wallet",
            REJECT,
            env.send(&wallet_calldata(proof_bytes(&rerand), &records)),
        );
    }

    // ------------------------------------------------------ altered batch
    {
        let accs: Vec<Account> = (0..4).map(|_| env.account()).collect();
        let ops: Vec<UserOperation> = accs.iter().map(|a| env.signed(a, 0)).collect();
        let extra = env.account();
        let extra_op = env.signed(&extra, 0);
        let batch = env.prover.authorize_batch(&ops, WalletKind::Groth16).await.expect("authorize");
        let rec = |v: &[UserOperation]| v.iter().map(UserOperation::to_wallet_op).collect::<Vec<_>>();
        let variants: Vec<(&str, Vec<UserOperation>)> = vec![
            ("two ops reordered", vec![ops[1].clone(), ops[0].clone(), ops[2].clone(), ops[3].clone()]),
            ("one op dropped", ops[..3].to_vec()),
            ("one op added", [ops.clone(), vec![extra_op]].concat()),
            ("one op duplicated", [ops.clone(), vec![ops[0].clone()]].concat()),
        ];
        for (what, v) in variants {
            m.push("altered batch", what, "wallet", REJECT, env.send(&wallet_calldata(&batch.proof, &rec(&v))));
        }
        let mut cd = batch.wallet_calldata.clone();
        cd[GROTH16_AUTH_LEN + 31] += 1;
        m.push("altered batch", "N header changed", "wallet", REJECT, env.send(&cd));
        m.push("altered batch", "truncated calldata", "wallet", REJECT, env.send(&batch.wallet_calldata[..batch.wallet_calldata.len() - 1]));
        m.push("altered batch", "untouched batch (control)", "wallet", ACCEPT, env.send(&batch.wallet_calldata));
    }

    // ------------------------------------------------------ invalid proofs
    {
        let acc = env.account();
        let ops = vec![env.signed(&acc, 0)];
        let records: Vec<WalletOp> = ops.iter().map(UserOperation::to_wallet_op).collect();
        let digest = batch_digest_of(&ops);
        let keys = env.prover.keys();
        let good = env.prove_digest(&keys, digest, env.program());
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("all-zero proof", vec![0u8; GROTH16_AUTH_LEN]),
            ("random bytes", (0..GROTH16_AUTH_LEN).map(|i| (i * 37 % 251) as u8).collect()),
        ];
        let mut a = proof_bytes(&good).to_vec();
        a[31] ^= 1;
        cases.push(("A point not on the curve", a));
        let mut c = proof_bytes(&good).to_vec();
        c[255] ^= 1;
        cases.push(("C point tampered", c));
        let foreign = Groth16Keys::setup(999).expect("setup");
        cases.push(("proof from another trusted setup", proof_bytes(&env.prove_digest(&foreign, digest, env.program())).to_vec()));
        cases.push(("proof for another program id", proof_bytes(&env.prove_digest(&keys, digest, [0x13; 32])).to_vec()));
        let wallet = env.prover.chain().wallet(WalletKind::Groth16).address;
        let other_chain = qevm_evm::batch_digest(&[ops[0].to_wallet_op().op_hash(2, &wallet)]);
        cases.push(("proof for the same op on another chain id", proof_bytes(&env.prove_digest(&keys, other_chain, env.program())).to_vec()));
        let other_wallet = qevm_evm::batch_digest(&[ops[0].to_wallet_op().op_hash(1, &[0x42; 20])]);
        cases.push(("proof for the same op on another wallet", proof_bytes(&env.prove_digest(&keys, other_wallet, env.program())).to_vec()));
        for (what, proof) in cases {
            m.push("invalid proof", what, "wallet", REJECT, env.send(&wallet_calldata(&proof, &records)));
        }
        m.push("invalid proof", "valid proof (control)", "wallet", ACCEPT, env.send(&wallet_calldata(proof_bytes(&good), &records)));
    }

    // -------------------------------------------------- soundness control
    {
        let acc = env.account();
        // No signature at all: the attacker proves the digest directly.
        let op = env.unsigned(&acc, 0);
        let records = vec![op.to_wallet_op()];
        let keys = env.prover.keys();
        let forged = env.prove_digest(&keys, batch_digest_of(std::slice::from_ref(&op)), env.program());
        m.push(
            "soundness (negative control)",
            "unsigned op, proof made directly with the public proving key",
            "wallet",
            GAP,
            env.send(&wallet_calldata(proof_bytes(&forged), &records)),
        );
    }
    m.0
}

pub fn security_markdown(results: &[CaseResult]) -> String {
    let passed = results.iter().filter(|r| r.pass).count();
    let mut md = String::from("# Security and correctness evaluation (supervisor point 6)\n\n");
    let _ = writeln!(
        md,
        "Generated by `qevm-cli security-report`. Every case runs through the real pipeline: bundler validation, \
         off-chain FIPS 204 verification (ML-DSA-44), and the wallet contract on revm with committed state. \
         **{passed}/{} cases behave as expected.**\n",
        results.len()
    );
    let _ = writeln!(
        md,
        "The automated test is `security::tests::security_matrix_behaves_as_expected` (`crates/core/src/security.rs`); \
         each row below is one named case in it. \"Base op\" is a correctly signed op of a fresh registered account: \
         chain id 1, the Q-EVM wallet, nonce 0, call data `transfer`. ML-DSA keys are fresh in every run, so \
         signatures and gas differ slightly between runs; outcomes do not.\n\n\
         \"Deciding check\" follows from how the input is built. The bundler reports its reason (see *observed*); \
         the wallet contract only reverts, so for wallet rows the reason is not part of the observation.\n"
    );
    let _ = writeln!(
        md,
        "| id | category | test name | input | decided by | deciding check | expected | observed | ok |\n\
         |---|---|---|---|---|---|---|---|:-:|"
    );
    for r in results {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.id,
            r.category,
            r.case,
            r.input,
            r.layer,
            r.check,
            r.expected,
            r.observed.replace('|', "/"),
            if r.pass { "✓" } else { "✗" }
        );
    }
    let _ = writeln!(
        md,
        "\n**Negative control.** The last case is expected to be *accepted*. It documents finding C1: the Groth16 \
         circuit binds the batch digest but does not verify the ML-DSA signature, so anyone with the public \
         proving key can authorise a registered account's op without its signature. Today the guarantee that \
         signatures are valid rests on the bundler's off-chain check (all `bundler` rows above). The case must flip \
         to *rejected* once ML-DSA verification is proven inside a zkVM (docs/future-work-zkvm-linux.md).\n\n\
         Further on-chain cases (G2 point outside the subgroup, public input ≥ r, failed-batch rollback) are \
         covered by `crates/evm/tests/wallet.rs`, as are two consequences of C1: an edited op with a *new* proof is \
         accepted, while an already executed op is rejected even with a new proof."
    );
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn security_matrix_behaves_as_expected() {
        let results = run_security_matrix().await;
        let failed: Vec<_> = results.iter().filter(|r| !r.pass).collect();
        assert!(failed.is_empty(), "unexpected outcomes: {failed:#?}");
        assert_eq!(results.len(), DETAILS.len(), "every case needs an entry in DETAILS");
    }
}
