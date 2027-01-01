use std::{str::FromStr, thread, time::Duration};

use chronohash_anchor::PDA_PREFIX;
use serde_json::json;
use solana_rpc_client::rpc_client::RpcClient;
use solana_rpc_client_api::{
    client_error::ErrorKind,
    config::RpcTransactionConfig,
    custom_error::{
        JSON_RPC_SERVER_ERROR_BLOCK_CLEANED_UP,
        JSON_RPC_SERVER_ERROR_TRANSACTION_HISTORY_NOT_AVAILABLE,
    },
    request::{RpcError, RpcRequest},
};
use solana_sdk::{
    commitment_config::CommitmentConfig,
    hash::Hash,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
    transaction::Transaction,
};
use solana_transaction_status::{
    EncodedConfirmedTransactionWithStatusMeta, EncodedTransaction, UiInstruction, UiMessage,
    UiParsedInstruction, UiTransactionEncoding, UiTransactionStatusMeta,
    option_serializer::OptionSerializer,
};

use crate::error::{ChronoHashError, Result};
use crate::protocol::{
    DecodedCommitment, MemoPayload, PersistenceMode, StateAnchorInfo, StateRecord,
    compute_pda_seed_hash,
};

pub const SPL_MEMO_V2_PROGRAM_ID: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const SPL_MEMO_V1_PROGRAM_ID: &str = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo";
const SYSTEM_PROGRAM: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");

pub const DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

pub fn known_genesis(cluster: &str) -> Option<&'static str> {
    match cluster {
        "devnet" => Some(DEVNET_GENESIS),
        "testnet" => Some("4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"),
        "mainnet" | "mainnet-beta" => Some("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub name: String,
    pub rpc_url: String,
}

impl ClusterConfig {
    pub fn from_name_or_url(spec: &str) -> Self {
        let (name, rpc_url) = match spec.to_ascii_lowercase().as_str() {
            "devnet" => ("devnet", "https://api.devnet.solana.com"),
            "testnet" => ("testnet", "https://api.testnet.solana.com"),
            "mainnet" | "mainnet-beta" => ("mainnet-beta", "https://api.mainnet-beta.solana.com"),
            "localhost" | "localnet" => ("localnet", "http://127.0.0.1:8899"),
            _ => ("custom", spec),
        };
        Self {
            name: name.into(),
            rpc_url: rpc_url.into(),
        }
    }

    pub fn explorer_tx_url(&self, signature: &str) -> Option<String> {
        let base = format!("https://explorer.solana.com/tx/{signature}");
        match self.name.as_str() {
            "mainnet-beta" | "mainnet" => Some(base),
            "devnet" | "testnet" => Some(format!("{base}?cluster={}", self.name)),
            _ => None,
        }
    }
}

pub(crate) fn finalized_client(url: &str) -> RpcClient {
    RpcClient::new_with_commitment(url.to_owned(), CommitmentConfig::finalized())
}

pub(crate) fn check_genesis(client: &RpcClient, expected: &Hash) -> Result<()> {
    let actual = client
        .get_genesis_hash()
        .map_err(|e| rpc_error("getGenesisHash", e))?;
    if actual != *expected {
        return Err(ChronoHashError::VerificationFailed(format!(
            "RPC genesis hash mismatch: expected {expected}, got {actual}"
        )));
    }
    Ok(())
}

pub fn expected_genesis(cluster: &str, custom: Option<&str>) -> Result<Hash> {
    let expected = match (known_genesis(cluster), custom) {
        (Some(known), Some(provided)) if known != provided => {
            return Err(ChronoHashError::VerificationFailed(format!(
                "--genesis-hash does not match {cluster}"
            )));
        }
        (Some(known), _) => known,
        (None, Some(provided)) => provided,
        (None, None) => {
            return Err(ChronoHashError::VerificationFailed(
                "custom/local clusters require a trusted --genesis-hash".into(),
            ));
        }
    };
    Hash::from_str(expected).map_err(|e| rpc_error("invalid expected genesis hash", e))
}

pub(crate) fn parse_program_id(program_id: &str) -> Result<Pubkey> {
    Pubkey::from_str(program_id).map_err(|e| rpc_error("invalid program ID", e))
}

pub fn derive_state_anchor(
    program_id: &str,
    alg: &str,
    content_hash: &str,
    fingerprint: &str,
    sig_hash: &str,
) -> Result<StateAnchorInfo> {
    let program_id = parse_program_id(program_id)?;
    let seed_hash = compute_pda_seed_hash(alg, content_hash, fingerprint, sig_hash)?;
    let (pda, bump) = Pubkey::find_program_address(&[PDA_PREFIX, &seed_hash], &program_id);
    Ok(StateAnchorInfo {
        program_id: program_id.to_string(),
        account_pubkey: pda.to_string(),
        bump,
        seed_hash_hex: hex::encode(seed_hash),
    })
}

pub(crate) fn anchor_for(program_id: &str, memo: &MemoPayload) -> Result<StateAnchorInfo> {
    derive_state_anchor(program_id, &memo.alg, &memo.h, &memo.fpr, &memo.sh)
}

pub(crate) fn fetch_state_record(
    client: &RpcClient,
    anchor: &StateAnchorInfo,
) -> Result<(StateRecord, u64)> {
    let expected_owner = parse_program_id(&anchor.program_id)?;
    let address =
        Pubkey::from_str(&anchor.account_pubkey).map_err(|e| rpc_error("invalid PDA", e))?;
    let response = client
        .get_account_with_commitment(&address, CommitmentConfig::finalized())
        .map_err(|e| rpc_error("finalized getAccountInfo", e))?;
    let account = response.value.ok_or_else(|| {
        ChronoHashError::VerificationFailed("finalized state account not found".into())
    })?;
    if account.owner != expected_owner || account.executable {
        return Err(ChronoHashError::VerificationFailed(format!(
            "invalid state account owner/executable flag: owner={} expected={expected_owner}",
            account.owner
        )));
    }
    let record = StateRecord::from_bytes(&account.data)?;
    if record.slot > response.context.slot {
        return Err(ChronoHashError::VerificationFailed(
            "state record is newer than the RPC response context".into(),
        ));
    }
    Ok((record, account.lamports))
}

pub fn build_memo_instruction(memo: &str, payer: &Pubkey) -> Instruction {
    Instruction {
        program_id: Pubkey::from_str_const(SPL_MEMO_V2_PROGRAM_ID),
        accounts: vec![AccountMeta::new_readonly(*payer, true)],
        data: memo.as_bytes().to_vec(),
    }
}

fn anchor_instruction(
    memo: &MemoPayload,
    anchor: &StateAnchorInfo,
    payer: &Pubkey,
) -> Result<Instruction> {
    let fields = DecodedCommitment::new(&memo.alg, &memo.h, &memo.fpr, &memo.sh)?;
    Ok(Instruction {
        program_id: parse_program_id(&anchor.program_id)?,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(
                Pubkey::from_str(&anchor.account_pubkey)
                    .map_err(|e| rpc_error("invalid PDA", e))?,
                false,
            ),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ],
        data: fields
            .as_wire()
            .instruction_data()
            .map_err(|e| rpc_error("create_record encoding", e))?,
    })
}

#[derive(Debug)]
pub struct StampRecord {
    pub signature: String,
    pub slot: u64,
    pub block_time: Option<i64>,
    pub state_anchor: Option<StateAnchorInfo>,
    pub fee: u64,
    pub rent: u64,
}

pub fn send_stamp(
    cluster: &ClusterConfig,
    payer: &Keypair,
    payload: &MemoPayload,
    mode: PersistenceMode,
    program_id: Option<&str>,
    genesis_hash: Option<&str>,
) -> Result<StampRecord> {
    payload.validate()?;
    let client = finalized_client(&cluster.rpc_url);
    check_genesis(&client, &expected_genesis(&cluster.name, genesis_hash)?)?;
    let anchor = if mode == PersistenceMode::MemoOnly {
        None
    } else {
        let program_id = program_id.ok_or_else(|| {
            rpc_error(
                "state-account/hybrid require --program-id",
                "missing program ID",
            )
        })?;
        Some(anchor_for(program_id, payload)?)
    };
    let mut instructions = Vec::new();
    if let Some(anchor) = &anchor {
        instructions.push(anchor_instruction(payload, anchor, &payer.pubkey())?);
    }
    if mode != PersistenceMode::StateAccount {
        instructions.push(build_memo_instruction(
            &payload.to_compact_json()?,
            &payer.pubkey(),
        ));
    }
    let blockhash = client
        .get_latest_blockhash()
        .map_err(|e| rpc_error("getLatestBlockhash", e))?;
    let transaction = Transaction::new_signed_with_payer(
        &instructions,
        Some(&payer.pubkey()),
        &[payer],
        blockhash,
    );
    let sig = client
        .send_and_confirm_transaction(&transaction)
        .map_err(|e| rpc_error("send and finalize transaction", e))?;

    let mut finalized = fetch_finalized_transaction(&client, &sig.to_string())?;
    for _ in 0..10 {
        if finalized.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(500));
        finalized = fetch_finalized_transaction(&client, &sig.to_string())?;
    }
    let finalized = finalized.ok_or_else(|| rpc_error("finalized transaction unavailable", sig))?;
    if mode != PersistenceMode::StateAccount && finalized.memo()?.payload != *payload {
        return Err(ChronoHashError::VerificationFailed(
            "finalized memo does not match submitted payload".into(),
        ));
    }
    let (block_time, rent) = if let Some(anchor) = &anchor {
        finalized.check_create_instruction(payload, anchor)?;
        let (state, _) = fetch_state_record(&client, anchor)?;
        if !state.matches_memo(payload) || state.slot != finalized.slot() {
            return Err(ChronoHashError::VerificationFailed(
                "finalized StateRecord does not match submitted payload and slot".into(),
            ));
        }
        (
            Some(state.unix_timestamp),
            finalized.created_account_deposit(anchor)?,
        )
    } else {
        (finalized.block_time(), 0)
    };
    Ok(StampRecord {
        signature: sig.to_string(),
        slot: finalized.slot(),
        block_time,
        state_anchor: anchor,
        fee: finalized.meta.fee,
        rent,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct OnChainMemoRecord {
    pub slot: u64,
    pub block_time: Option<i64>,
    pub raw_memo: String,
    pub payload: MemoPayload,
}

pub fn fetch_memo_transaction(
    cluster: &ClusterConfig,
    signature: &str,
) -> Result<OnChainMemoRecord> {
    let client = finalized_client(&cluster.rpc_url);
    if let Some(genesis) = known_genesis(&cluster.name) {
        check_genesis(&client, &expected_genesis(&cluster.name, Some(genesis))?)?;
    }
    fetch_finalized_transaction(&client, signature)?
        .ok_or_else(|| rpc_error("finalized transaction unavailable", signature))?
        .memo()
}

pub(crate) struct FinalizedTransaction {
    slot: u64,
    block_time: Option<i64>,
    top_level: Vec<UiInstruction>,
    account_keys: Vec<String>,
    meta: UiTransactionStatusMeta,
}

impl FinalizedTransaction {
    pub(crate) fn slot(&self) -> u64 {
        self.slot
    }
    pub(crate) fn block_time(&self) -> Option<i64> {
        self.block_time
    }

    pub(crate) fn memo(&self) -> Result<OnChainMemoRecord> {
        let OptionSerializer::Some(inner) = &self.meta.inner_instructions else {
            return Err(ChronoHashError::Memo(
                "RPC did not supply inner instruction metadata".into(),
            ));
        };
        let raw_memo = extract_unique_memo(
            self.top_level
                .iter()
                .chain(inner.iter().flat_map(|group| &group.instructions)),
        )?;
        let payload = MemoPayload::from_json(&raw_memo)?;
        Ok(OnChainMemoRecord {
            slot: self.slot,
            block_time: self.block_time,
            raw_memo,
            payload,
        })
    }

    pub(crate) fn check_create_instruction(
        &self,
        memo: &MemoPayload,
        anchor: &StateAnchorInfo,
    ) -> Result<()> {
        let payer = self
            .account_keys
            .first()
            .ok_or_else(|| rpc_error("transaction without payer", "invalid account keys"))?;
        let expected = anchor_instruction(
            memo,
            anchor,
            &Pubkey::from_str(payer).map_err(|e| rpc_error("invalid payer", e))?,
        )?;
        let expected_accounts = expected
            .accounts
            .iter()
            .map(|a| a.pubkey.to_string())
            .collect::<Vec<_>>();
        let expected_data = solana_sdk::bs58::encode(&expected.data).into_string();
        let matches = self.top_level.iter().filter(|ix| matches!(ix,
            UiInstruction::Parsed(UiParsedInstruction::PartiallyDecoded(ix))
                if ix.program_id == anchor.program_id && ix.accounts == expected_accounts && ix.data == expected_data
        )).count();
        if matches != 1 {
            return Err(ChronoHashError::VerificationFailed(
                "transaction lacks the expected PDA create_record instruction".into(),
            ));
        }
        Ok(())
    }

    fn created_account_deposit(&self, anchor: &StateAnchorInfo) -> Result<u64> {
        let idx = self
            .account_keys
            .iter()
            .position(|k| k == &anchor.account_pubkey);
        match idx.and_then(|i| {
            Some((
                *self.meta.pre_balances.get(i)?,
                *self.meta.post_balances.get(i)?,
            ))
        }) {
            Some((0, post)) if post > 0 => Ok(post),
            _ => Err(rpc_error(
                "cannot read the account creation deposit",
                "invalid transaction balances",
            )),
        }
    }
}

pub(crate) fn fetch_finalized_transaction(
    client: &RpcClient,
    signature: &str,
) -> Result<Option<FinalizedTransaction>> {
    let sig = Signature::from_str(signature)
        .map_err(|e| rpc_error("invalid transaction signature", e))?;
    let config = RpcTransactionConfig {
        encoding: Some(UiTransactionEncoding::JsonParsed),
        commitment: Some(CommitmentConfig::finalized()),
        max_supported_transaction_version: Some(0),
    };
    let result = match client.send::<Option<EncodedConfirmedTransactionWithStatusMeta>>(
        RpcRequest::GetTransaction,
        json!([sig.to_string(), config]),
    ) {
        Ok(Some(result)) => result,
        Ok(None) => return Ok(None),
        Err(e) => match e.kind() {
            ErrorKind::RpcError(RpcError::RpcResponseError {
                code:
                    JSON_RPC_SERVER_ERROR_BLOCK_CLEANED_UP
                    | JSON_RPC_SERVER_ERROR_TRANSACTION_HISTORY_NOT_AVAILABLE,
                ..
            }) => return Ok(None),
            _ => return Err(rpc_error("finalized getTransaction", e)),
        },
    };
    let meta = result
        .transaction
        .meta
        .ok_or_else(|| rpc_error("missing transaction metadata", "cannot prove success"))?;
    if meta.err.is_some() || meta.status.is_err() {
        return Err(rpc_error(
            "on-chain transaction failed",
            format!("{:?}", meta.err),
        ));
    }
    let EncodedTransaction::Json(tx) = result.transaction.transaction else {
        return Err(rpc_error(
            "unexpected RPC encoding",
            "expected JsonParsed transaction",
        ));
    };
    if tx.signatures.first().map(String::as_str) != Some(signature) {
        return Err(rpc_error(
            "RPC transaction signature mismatch",
            "response does not match requested transaction",
        ));
    }
    let UiMessage::Parsed(message) = tx.message else {
        return Err(rpc_error(
            "unexpected RPC encoding",
            "expected parsed transaction instructions",
        ));
    };
    Ok(Some(FinalizedTransaction {
        slot: result.slot,
        block_time: result.block_time,
        top_level: message.instructions,
        account_keys: message
            .account_keys
            .into_iter()
            .map(|account| account.pubkey)
            .collect(),
        meta,
    }))
}

fn extract_unique_memo<'a>(
    instructions: impl IntoIterator<Item = &'a UiInstruction>,
) -> Result<String> {
    fn is_memo(program: &str) -> bool {
        matches!(program, SPL_MEMO_V1_PROGRAM_ID | SPL_MEMO_V2_PROGRAM_ID)
    }
    let mut memo = None;
    for ix in instructions {
        let candidate = match ix {
            UiInstruction::Parsed(UiParsedInstruction::Parsed(p)) if is_memo(&p.program_id) => p
                .parsed
                .as_str()
                .ok_or_else(|| ChronoHashError::Memo("invalid parsed SPL Memo".into()))?
                .to_owned(),
            UiInstruction::Parsed(UiParsedInstruction::PartiallyDecoded(p))
                if is_memo(&p.program_id) =>
            {
                let decoded = solana_sdk::bs58::decode(&p.data)
                    .into_vec()
                    .map_err(|e| ChronoHashError::Memo(format!("invalid SPL Memo base58: {e}")))?;
                String::from_utf8(decoded)
                    .map_err(|e| ChronoHashError::Memo(format!("invalid SPL Memo UTF-8: {e}")))?
            }
            UiInstruction::Compiled(_) => {
                return Err(ChronoHashError::Memo(
                    "unresolved compiled instruction in parsed transaction".into(),
                ));
            }
            _ => continue,
        };
        if memo.replace(candidate).is_some() {
            return Err(ChronoHashError::Memo(
                "ambiguous transaction: multiple SPL Memo instructions".into(),
            ));
        }
    }
    memo.ok_or_else(|| ChronoHashError::Memo("no SPL Memo instruction found".into()))
}

pub fn request_airdrop(cluster: &ClusterConfig, pubkey: &Pubkey, lamports: u64) -> Result<String> {
    if !matches!(cluster.name.as_str(), "devnet" | "testnet" | "localnet") {
        return Err(rpc_error("airdrop", "requires devnet, testnet or localnet"));
    }
    let client = finalized_client(&cluster.rpc_url);
    if let Some(genesis) = known_genesis(&cluster.name) {
        check_genesis(&client, &expected_genesis(&cluster.name, Some(genesis))?)?;
    }
    let sig = client
        .request_airdrop(pubkey, lamports)
        .map_err(|e| rpc_error("requestAirdrop", e))?;
    let blockhash = client
        .get_latest_blockhash()
        .map_err(|e| rpc_error("getLatestBlockhash", e))?;
    client
        .confirm_transaction_with_spinner(&sig, &blockhash, CommitmentConfig::finalized())
        .map_err(|e| rpc_error("finalize airdrop", e))?;
    Ok(sig.to_string())
}

pub fn get_balance(cluster: &ClusterConfig, pubkey: &Pubkey) -> Result<u64> {
    finalized_client(&cluster.rpc_url)
        .get_balance(pubkey)
        .map_err(|e| rpc_error("getBalance", e))
}

fn rpc_error(context: &str, e: impl std::fmt::Display) -> ChronoHashError {
    ChronoHashError::Solana(format!("{context}: {e}"))
}
