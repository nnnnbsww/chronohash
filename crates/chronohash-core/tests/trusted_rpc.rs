use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use chronohash_core::hash::{HashAlg, hash_bytes};
use chronohash_core::pgp_signer::{
    KeyProfile, generate_signing_key, parse_secret_key, sign_statement,
};
use chronohash_core::protocol::{
    MemoPayload, PersistenceMode, ProofFile, StateRecord, build_canonical_statement,
};
use chronohash_core::solana_client::{DEVNET_GENESIS, SPL_MEMO_V2_PROGRAM_ID, derive_state_anchor};
use chronohash_core::verify::{VerificationOptions, verify_notarization};
use serde_json::{Value, json};
use solana_sdk::{pubkey::Pubkey, signature::Signature};
use tiny_http::{Response, Server};

struct Rpc {
    url: String,
    requests: Arc<Mutex<Vec<Value>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Rpc {
    fn new(genesis: &str, tx: Value, account: Value) -> Self {
        let server = Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr());
        let genesis = genesis.to_owned();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let requests_out = Arc::clone(&requests);
        let stop_flag = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                let Some(mut request) = server.recv_timeout(Duration::from_millis(25)).unwrap()
                else {
                    continue;
                };
                let call: Value = serde_json::from_reader(request.as_reader()).unwrap();
                let result = match call["method"].as_str().unwrap() {
                    "getGenesisHash" => json!(genesis),
                    "getTransaction" => tx.clone(),
                    "getAccountInfo" => account.clone(),
                    _ => panic!("unexpected RPC request: {call}"),
                };
                requests_out.lock().unwrap().push(call.clone());
                request
                    .respond(Response::from_string(
                        json!({"jsonrpc":"2.0","id": call["id"],"result": result}).to_string(),
                    ))
                    .unwrap();
            }
        });
        Self {
            url,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn assert_finalized(&self) {
        let calls = self.requests.lock().unwrap();
        assert!(calls.iter().any(|call| call["method"] == "getGenesisHash"));
        for call in calls
            .iter()
            .filter(|call| call["method"] != "getGenesisHash")
        {
            assert_eq!(call["params"][1]["commitment"], "finalized");
        }
    }
}

impl Drop for Rpc {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

fn proof() -> ProofFile {
    let key = generate_signing_key("RPC regression test", KeyProfile::Ed25519V4, None).unwrap();
    let secret = parse_secret_key(key.secret_key_armored.as_bytes()).unwrap();
    let h = hash_bytes(HashAlg::Sha256, b"file contents");
    let sig = sign_statement(&secret, None, &build_canonical_statement("sha256", &h)).unwrap();
    ProofFile {
        version: 1,
        cluster: "devnet".into(),
        rpc_url: "http://127.0.0.1:1".into(),
        tx_signature: Signature::from([42; 64]).to_string(),
        slot: 999,
        block_time: Some(Utc::now().timestamp() + 3),
        memo: MemoPayload::new(
            "sha256",
            h,
            sig.fingerprint,
            sig.key_algorithm,
            sig.signature_sha256,
        ),
        pgp_signature_b64: STANDARD.encode(sig.raw_signature_bytes),
        pgp_signature_armored: None,
        pgp_public_key_armored: Some(key.public_key_armored),
        persistence: PersistenceMode::MemoOnly,
        state_anchor: None,
        archive_rpcs: vec!["http://127.0.0.1:1".into()],
        external_anchors: vec![],
    }
}

fn memo_ix(payload: &MemoPayload) -> Value {
    json!({"program": "spl-memo", "programId": SPL_MEMO_V2_PROGRAM_ID,
        "parsed": payload.to_compact_json().unwrap(), "stackHeight": 1})
}

fn memo_tx(proof: &ProofFile) -> Value {
    json!({ "slot": proof.slot, "blockTime": proof.block_time,
        "transaction": {"signatures": [proof.tx_signature], "message": {
            "accountKeys": [], "recentBlockhash": Pubkey::default().to_string(),
            "instructions": [memo_ix(&proof.memo)]}},
        "meta": { "err": null, "status": {"Ok": null}, "fee":5000,
            "preBalances":[], "postBalances":[], "innerInstructions": [] }
    })
}

fn check(proof: &ProofFile, urls: &[String], archive: &[String], program: Option<&str>) -> String {
    let result = verify_notarization(
        &proof.memo.h,
        proof,
        proof.pgp_public_key_armored.as_ref().unwrap().as_bytes(),
        &VerificationOptions {
            rpc_urls: urls,
            archive_rpcs: archive,
            program_id: program,
            ..Default::default()
        },
    );
    match result {
        Ok(_) => "ok".into(),
        Err(e) => e.to_string(),
    }
}

#[test]
fn proof_cannot_select_rpc_and_trusted_rpc_genesis_and_results_must_agree() {
    let proof = proof();
    let healthy = Rpc::new(DEVNET_GENESIS, memo_tx(&proof), Value::Null);
    assert!(check(&proof, &[], &[], None).contains("trusted --rpc-url"));
    assert_eq!(
        check(&proof, std::slice::from_ref(&healthy.url), &[], None),
        "ok"
    );
    healthy.assert_finalized();

    let mut old = memo_tx(&proof);
    old["slot"] = json!(12);
    let inconsistent = Rpc::new(DEVNET_GENESIS, old, Value::Null);
    let wrong_cluster = Rpc::new(
        &Pubkey::new_unique().to_string(),
        memo_tx(&proof),
        Value::Null,
    );
    assert!(
        check(
            &proof,
            &[healthy.url.clone(), inconsistent.url.clone()],
            &[],
            None
        )
        .contains("RPCs disagree")
    );
    assert!(
        check(&proof, std::slice::from_ref(&wrong_cluster.url), &[], None)
            .contains("genesis hash mismatch")
    );
    assert_eq!(wrong_cluster.requests.lock().unwrap().len(), 1);

    let pruned = Rpc::new(DEVNET_GENESIS, Value::Null, Value::Null);
    assert!(check(&proof, std::slice::from_ref(&pruned.url), &[], None).contains("--archive-rpc"));
    assert_eq!(
        check(
            &proof,
            std::slice::from_ref(&pruned.url),
            std::slice::from_ref(&healthy.url),
            None
        ),
        "ok"
    );
    assert!(
        check(
            &proof,
            std::slice::from_ref(&pruned.url),
            std::slice::from_ref(&wrong_cluster.url),
            None
        )
        .contains("genesis hash mismatch")
    );
}

#[test]
fn rejects_tampered_memo_and_multiple_top_level_or_inner_memos() {
    let proof = proof();
    let mut scenarios = Vec::new();
    let mut edited = memo_tx(&proof);
    let mut memo = proof.memo.clone();
    memo.sh = "ab".repeat(32);
    edited["transaction"]["message"]["instructions"][0] = memo_ix(&memo);
    scenarios.push((edited, "does not match proof"));
    let mut multiple = memo_tx(&proof);
    multiple["transaction"]["message"]["instructions"] =
        json!([memo_ix(&proof.memo), memo_ix(&proof.memo)]);
    scenarios.push((multiple, "multiple SPL Memo"));
    let mut inner = memo_tx(&proof);
    inner["meta"]["innerInstructions"] =
        json!([{"index": 0, "instructions": [memo_ix(&proof.memo)]}]);
    scenarios.push((inner, "multiple SPL Memo"));
    let mut missing = memo_tx(&proof);
    missing["meta"]["innerInstructions"] = Value::Null;
    scenarios.push((missing, "did not supply inner instruction"));
    for (tx, error) in scenarios {
        let rpc = Rpc::new(DEVNET_GENESIS, tx, Value::Null);
        assert!(check(&proof, std::slice::from_ref(&rpc.url), &[], None).contains(error));
    }
}

#[test]
fn validates_hybrid_pda_and_transaction_and_rejects_tampered_proof() {
    let mut proof = proof();
    proof.persistence = PersistenceMode::Hybrid;
    let program = Pubkey::new_unique().to_string();
    let anchor = derive_state_anchor(
        &program,
        &proof.memo.alg,
        &proof.memo.h,
        &proof.memo.fpr,
        &proof.memo.sh,
    )
    .unwrap();
    proof.state_anchor = Some(anchor.clone());
    let record = StateRecord {
        version: 1,
        alg: proof.memo.alg.clone(),
        content_hash_hex: proof.memo.h.clone(),
        fingerprint_hex: proof.memo.fpr.clone(),
        sig_hash_hex: proof.memo.sh.clone(),
        slot: proof.slot,
        unix_timestamp: proof.block_time.unwrap(),
    };
    let mut account = json!({"context":{"slot":proof.slot + 10}, "value": {
        "owner": program, "data":[STANDARD.encode(record.to_bytes().unwrap()), "base64"],
        "executable":false, "lamports":1000000, "rentEpoch":0 }});
    let h = hex::decode(&proof.memo.h).unwrap();
    let fpr = hex::decode(&proof.memo.fpr).unwrap();
    let sh = hex::decode(&proof.memo.sh).unwrap().try_into().unwrap();
    let instruction = chronohash_anchor::Commitment {
        alg: 1,
        h: &h,
        fpr: &fpr,
        sh: &sh,
    }
    .instruction_data()
    .unwrap();
    let payer = Pubkey::new_unique().to_string();
    let mut tx = memo_tx(&proof);
    tx["transaction"]["message"]["accountKeys"] =
        json!([{"pubkey":payer,"signer":true,"writable":true}]);
    tx["transaction"]["message"]["instructions"].as_array_mut().unwrap().push(json!({
        "programId": program, "accounts": [payer, anchor.account_pubkey, Pubkey::default().to_string()],
        "data": solana_sdk::bs58::encode(instruction).into_string(), "stackHeight": 1
    }));
    let rpc = Rpc::new(DEVNET_GENESIS, tx.clone(), account.clone());
    let urls = std::slice::from_ref(&rpc.url);
    assert_eq!(check(&proof, urls, &[], Some(&program)), "ok");
    let mut state_only = proof.clone();
    state_only.persistence = PersistenceMode::StateAccount;
    let pruned = Rpc::new(DEVNET_GENESIS, Value::Null, account.clone());
    assert_eq!(
        check(
            &state_only,
            std::slice::from_ref(&pruned.url),
            &[],
            Some(&program)
        ),
        "ok"
    );
    assert!(
        pruned
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r["method"] != "getTransaction")
    );
    assert!(
        check(
            &proof,
            std::slice::from_ref(&pruned.url),
            &[],
            Some(&program)
        )
        .contains("--archive-rpc")
    );
    assert!(check(&proof, urls, &[], None).contains("trusted --program-id"));
    assert!(
        check(&proof, urls, &[], Some(&Pubkey::new_unique().to_string()))
            .contains("program_id does not match")
    );
    let mut bad = proof.clone();
    bad.state_anchor.as_mut().unwrap().bump ^= 1;
    assert!(check(&bad, urls, &[], Some(&program)).contains("PDA, bump or seed hash"));
    bad = proof.clone();
    bad.memo.sh = "ab".repeat(32);
    assert!(check(&bad, urls, &[], Some(&program)).contains("signature hash mismatch"));
    bad = proof.clone();
    bad.memo.fpr = "AB".repeat(20);
    assert!(check(&bad, urls, &[], Some(&program)).contains("signer fingerprint mismatch"));
    bad = proof.clone();
    bad.slot += 1;
    assert!(check(&bad, urls, &[], Some(&program)).contains("slot or timestamp"));
    let mut unrelated_tx = tx.clone();
    unrelated_tx["transaction"]["message"]["instructions"]
        .as_array_mut()
        .unwrap()
        .pop();
    let unrelated = Rpc::new(DEVNET_GENESIS, unrelated_tx, account.clone());
    assert!(
        check(
            &proof,
            std::slice::from_ref(&unrelated.url),
            &[],
            Some(&program)
        )
        .contains("create_record instruction")
    );
    account["value"]["owner"] = json!(Pubkey::new_unique().to_string());
    let bad_owner = Rpc::new(DEVNET_GENESIS, tx, account);
    assert!(
        check(
            &proof,
            std::slice::from_ref(&bad_owner.url),
            &[],
            Some(&program)
        )
        .contains("invalid state account owner")
    );
    rpc.assert_finalized();
}
