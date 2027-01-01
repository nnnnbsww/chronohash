#![cfg(target_os = "linux")]

use chronohash_anchor::{Commitment, PDA_PREFIX};
use chronohash_core::protocol::StateRecord;
use chronohash_core::solana_client::derive_state_anchor;
use litesvm::LiteSVM;
use solana_sdk::{
    clock::Clock,
    instruction::{AccountMeta, Instruction, InstructionError},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::{Transaction, TransactionError},
};

fn send(
    svm: &mut LiteSVM,
    payer: &Keypair,
    instruction: Instruction,
) -> Result<(), TransactionError> {
    svm.expire_blockhash();
    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[payer],
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .map(|_| ())
        .map_err(|failure| failure.err)
}

#[test]
#[ignore = "requires cargo build-sbf; run with CHRONOHASH_SBF set to the compiled .so"]
fn create_only_program_uses_clock_and_exact_record_layout() {
    let mut svm = LiteSVM::new();
    let program = Pubkey::new_unique();
    svm.add_program_from_file(program, std::env::var("CHRONOHASH_SBF").unwrap())
        .unwrap();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000).unwrap();
    let clock = Clock {
        slot: 876,
        unix_timestamp: 1_700_000_203,
        ..Clock::default()
    };
    svm.warp_to_slot(clock.slot);
    svm.set_sysvar(&clock);

    for (alg_id, alg, hash_len, fpr_len) in [(1, "sha256", 32, 20), (2, "sha512", 64, 32)] {
        let h = vec![0xcd; hash_len];
        let fpr = vec![0xab; fpr_len];
        let sh = [0xef; 32];
        let commitment = Commitment {
            alg: alg_id,
            h: &h,
            fpr: &fpr,
            sh: &sh,
        };
        let expected = StateRecord {
            version: 1,
            alg: alg.into(),
            content_hash_hex: hex::encode(&h),
            fingerprint_hex: hex::encode_upper(&fpr),
            sig_hash_hex: hex::encode(sh),
            slot: clock.slot,
            unix_timestamp: clock.unix_timestamp,
        };
        let anchor = derive_state_anchor(
            &program.to_string(),
            alg,
            &expected.content_hash_hex,
            &expected.fingerprint_hex,
            &expected.sig_hash_hex,
        )
        .unwrap();
        let address = anchor.account_pubkey.parse::<Pubkey>().unwrap();
        assert_eq!(
            address,
            Pubkey::find_program_address(&[PDA_PREFIX, &commitment.seed_hash()], &program).0
        );
        let instruction = Instruction {
            program_id: program,
            accounts: vec![
                AccountMeta::new(payer.pubkey(), true),
                AccountMeta::new(address, false),
                AccountMeta::new_readonly(Pubkey::default(), false),
            ],
            data: commitment.instruction_data().unwrap(),
        };
        for (idx, bad_value) in [(0, 1), (1, 3), (2, 31), (3, 21)] {
            let mut invalid = instruction.clone();
            invalid.data[idx] = bad_value;
            assert_eq!(
                send(&mut svm, &payer, invalid),
                Err(TransactionError::InstructionError(
                    0,
                    InstructionError::InvalidInstructionData
                ))
            );
            assert!(svm.get_account(&address).is_none());
        }
        let mut trailing = instruction.clone();
        trailing.data.extend_from_slice(&123_i64.to_le_bytes());
        assert_eq!(
            send(&mut svm, &payer, trailing),
            Err(TransactionError::InstructionError(
                0,
                InstructionError::InvalidInstructionData
            ))
        );
        assert!(svm.get_account(&address).is_none());
        let mut truncated = instruction.clone();
        truncated.data.pop();
        assert_eq!(
            send(&mut svm, &payer, truncated),
            Err(TransactionError::InstructionError(
                0,
                InstructionError::InvalidInstructionData
            ))
        );
        let mut wrong_seed = instruction.clone();
        *wrong_seed.data.last_mut().unwrap() ^= 1;
        assert_eq!(
            send(&mut svm, &payer, wrong_seed),
            Err(TransactionError::InstructionError(
                0,
                InstructionError::InvalidSeeds
            ))
        );
        assert!(svm.get_account(&address).is_none());

        send(&mut svm, &payer, instruction.clone()).unwrap();
        let record = svm.get_account(&address).unwrap();
        assert_eq!(record.owner, program);
        assert_eq!(
            record.lamports,
            svm.minimum_balance_for_rent_exemption(record.data.len())
        );
        assert_eq!(record.data, expected.to_bytes().unwrap());
        assert_eq!(StateRecord::from_bytes(&record.data).unwrap(), expected);
        svm.set_sysvar(&Clock {
            unix_timestamp: clock.unix_timestamp + 11,
            ..clock.clone()
        });
        assert_eq!(
            send(&mut svm, &payer, instruction),
            Err(TransactionError::InstructionError(
                0,
                InstructionError::AccountAlreadyInitialized
            ))
        );
        assert_eq!(svm.get_account(&address).unwrap(), record);
        svm.set_sysvar(&clock);
    }
}
