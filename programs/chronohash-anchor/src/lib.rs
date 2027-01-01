//! Native, create-only ChronoHash Solana program.

use solana_program::{
    account_info::{AccountInfo, next_account_info},
    clock::Clock,
    entrypoint::ProgramResult,
    hash::hashv,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    sysvar::Sysvar,
};
use solana_system_interface::{instruction::create_account, program as system_program};

#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
solana_program::entrypoint!(process_instruction);

pub const PDA_PREFIX: &[u8] = b"chronohash";
pub const RECORD_MAGIC: &[u8; 4] = b"CHSH";
pub const RECORD_VERSION: u8 = 1;
pub const RECORD_HEADER_LEN: usize = 56;
const CREATE_RECORD: u8 = 0;

pub fn hash_len(alg: u8) -> Option<usize> {
    match alg {
        1 => Some(32),
        2 => Some(64),
        _ => None,
    }
}

pub fn record_len(alg: u8, h_len: usize, fpr_len: usize) -> Option<usize> {
    (hash_len(alg) == Some(h_len) && matches!(fpr_len, 20 | 32))
        .then(|| RECORD_HEADER_LEN + h_len + fpr_len)
}

pub struct Commitment<'a> {
    pub alg: u8,
    pub h: &'a [u8],
    pub fpr: &'a [u8],
    pub sh: &'a [u8; 32],
}

impl Commitment<'_> {
    pub fn seed_hash(&self) -> [u8; 32] {
        let mut h = [0; 128];
        let mut fpr = [0; 64];
        let mut sh = [0; 64];
        hashv(&[
            b"chronohash:pda:v1:",
            if self.alg == 1 { b"sha256" } else { b"sha512" },
            b":",
            write_hex(self.h, &mut h, b"0123456789abcdef"),
            b":",
            write_hex(self.fpr, &mut fpr, b"0123456789ABCDEF"),
            b":",
            write_hex(self.sh, &mut sh, b"0123456789abcdef"),
        ])
        .to_bytes()
    }

    pub fn instruction_data(&self) -> Result<Vec<u8>, ProgramError> {
        record_len(self.alg, self.h.len(), self.fpr.len())
            .ok_or(ProgramError::InvalidInstructionData)?;
        let mut data = vec![
            CREATE_RECORD,
            self.alg,
            self.h.len() as u8,
            self.fpr.len() as u8,
        ];
        data.extend_from_slice(self.h);
        data.extend_from_slice(self.fpr);
        data.extend_from_slice(self.sh);
        Ok(data)
    }

    fn parse(data: &[u8]) -> Result<Commitment<'_>, ProgramError> {
        let &[CREATE_RECORD, alg, h_len, fpr_len, ref body @ ..] = data else {
            return Err(ProgramError::InvalidInstructionData);
        };
        let (h_len, fpr_len) = (usize::from(h_len), usize::from(fpr_len));
        if record_len(alg, h_len, fpr_len).is_none() || body.len() != h_len + fpr_len + 32 {
            return Err(ProgramError::InvalidInstructionData);
        }
        Ok(Commitment {
            alg,
            h: &body[..h_len],
            fpr: &body[h_len..h_len + fpr_len],
            sh: body[h_len + fpr_len..].try_into().unwrap(),
        })
    }
}

fn write_hex<'a>(bytes: &[u8], out: &'a mut [u8], alphabet: &[u8; 16]) -> &'a [u8] {
    let out = &mut out[..bytes.len() * 2];
    for (b, pair) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
        pair[0] = alphabet[(b >> 4) as usize];
        pair[1] = alphabet[(b & 15) as usize];
    }
    out
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let fields = Commitment::parse(data)?;
    let accounts = &mut accounts.iter();
    let payer = next_account_info(accounts)?;
    let record = next_account_info(accounts)?;
    let system = next_account_info(accounts)?;
    if accounts.next().is_some() || system.key != &system_program::ID {
        return Err(ProgramError::InvalidArgument);
    }
    if !payer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !payer.is_writable || !record.is_writable || payer.key == record.key {
        return Err(ProgramError::InvalidArgument);
    }
    let seed_hash = fields.seed_hash();
    let (expected, bump) = Pubkey::find_program_address(&[PDA_PREFIX, &seed_hash], program_id);
    if record.key != &expected {
        return Err(ProgramError::InvalidSeeds);
    }
    if record.owner != &system_program::ID || record.lamports() != 0 || !record.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    let len = RECORD_HEADER_LEN + fields.h.len() + fields.fpr.len();
    let clock = Clock::get()?;
    let deposit = Rent::get()?.minimum_balance(len);
    invoke_signed(
        &create_account(payer.key, record.key, deposit, len as u64, program_id),
        &[payer.clone(), record.clone(), system.clone()],
        &[&[PDA_PREFIX, &seed_hash, &[bump]]],
    )?;

    let mut out = record.try_borrow_mut_data()?;
    out[..4].copy_from_slice(RECORD_MAGIC);
    out[4..8].copy_from_slice(&[
        RECORD_VERSION,
        fields.alg,
        fields.h.len() as u8,
        fields.fpr.len() as u8,
    ]);
    out[8..16].copy_from_slice(&clock.slot.to_le_bytes());
    out[16..24].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
    out[24..56].copy_from_slice(fields.sh);
    let h_end = RECORD_HEADER_LEN + fields.h.len();
    out[RECORD_HEADER_LEN..h_end].copy_from_slice(fields.h);
    out[h_end..].copy_from_slice(fields.fpr);
    Ok(())
}
