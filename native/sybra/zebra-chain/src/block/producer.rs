//! Fixed-roster pre-work authorization on the Kallima network.

use secp256k1::{
    schnorr::Signature, XOnlyPublicKey,
};
use sha2::{Digest, Sha256};

use crate::{
    block::{Block, Height, MAX_BLOCK_BYTES},
    parameters::producer_roster::{self, RULE},
    serialization::{CompactSizeMessage, ZcashDeserialize, ZcashSerialize},
    transparent,
};

/// PUSHDATA1(79), Zebra marker, separator, admission magic and format version.
const PREFIX: &[u8] = b"\x4c\x4f\xf0\x9f\xa6\x93: SYPA\x01";

/// A fixed-roster authorization failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The coinbase does not contain the unique fixed-size record.
    #[error("invalid producer authorization record")]
    Record,
    /// The record names an ID outside the compiled roster.
    #[error("unenrolled producer ID {0}")]
    Unenrolled(u32),
    /// The block conflicts with the adopted predecessor tip.
    #[error("producer roster transition anchor mismatch")]
    TransitionAnchor,
    /// The enrolled key did not authorize this complete template.
    #[error("invalid producer authorization signature")]
    Signature,
}

/// Verify admission against the schedule selected by the block's network.
pub fn verify_for(
    block: &Block,
    height: Height,
    schedule: producer_roster::Schedule,
) -> Result<(), Error> {
    let roster = schedule.roster(height);
    verify_with(
        block,
        height,
        schedule.chain_id(),
        roster.digest,
        roster.producers,
    )
}

/// Parse the sole coinbase input in its actual serialization. Return the signature's
/// structural byte offset; opaque bytes in shielded data are never searched for a marker.
fn record(bytes: &[u8], version: u32, height: Height) -> Result<(u32, usize), Error> {
    // V4 starts with version and group ID. V5/V6 additionally encode branch ID,
    // lock time and expiry height before their transparent inputs.
    let header_len = match version {
        4 => 8,
        5 | 6 => 20,
        _ => return Err(Error::Record),
    };
    let mut tail = bytes.get(header_len..).ok_or(Error::Record)?;
    let count = CompactSizeMessage::zcash_deserialize(&mut tail).map_err(|_| Error::Record)?;
    if usize::from(count) != 1 {
        return Err(Error::Record);
    }
    let outpoint =
        transparent::OutPoint::zcash_deserialize(&mut tail).map_err(|_| Error::Record)?;
    if outpoint.hash.0 != [0; 32] || outpoint.index != u32::MAX {
        return Err(Error::Record);
    }
    let len = CompactSizeMessage::zcash_deserialize(&mut tail).map_err(|_| Error::Record)?;
    let len = usize::from(len);
    let script = tail.get(..len).ok_or(Error::Record)?;
    let (encoded_height, data) =
        transparent::serialize::parse_coinbase_height(script).map_err(|_| Error::Record)?;
    let payload = data.strip_prefix(PREFIX).ok_or(Error::Record)?;
    if height != encoded_height || height == Height(0) || payload.len() != 4 + 64 {
        return Err(Error::Record);
    }
    let id = u32::from_le_bytes(payload[..4].try_into().expect("checked producer ID length"));
    Ok((id, bytes.len() - tail.len() + len - 64))
}

fn verify_with(
    block: &Block,
    height: Height,
    chain_id: &[u8; 32],
    roster_digest: &[u8; 32],
    producers: &[(u32, [u8; 32])],
) -> Result<(), Error> {
    let parsed = SigningRecord::read(block, height)?;
    let id = parsed.id;
    let (_, key) = producers
        .iter()
        .find(|(candidate, _)| *candidate == id)
        .ok_or(Error::Unenrolled(id))?;
    let key = XOnlyPublicKey::from_byte_array(*key).map_err(|_| Error::Record)?;
    let signature = Signature::from_byte_array(parsed.signature());
    let digest = parsed.message(block, height, chain_id, roster_digest)?;
    signature
        .verify(&digest, &key)
        .map_err(|_| Error::Signature)
}

struct SigningRecord {
    bytes: Vec<u8>,
    id: u32,
    offset: usize,
}

impl SigningRecord {
    fn read(block: &Block, height: Height) -> Result<Self, Error> {
        let (coinbase, rest) = block.transactions.split_first().ok_or(Error::Record)?;
        if !coinbase.is_coinbase() || !rest.iter().all(|tx| tx.is_valid_non_coinbase()) {
            return Err(Error::Record);
        }

        // Allocate at most one bounded coinbase; stream the rest of the canonical body.
        let size = coinbase.zcash_serialized_size();
        if u64::try_from(size).map_err(|_| Error::Record)? > MAX_BLOCK_BYTES {
            return Err(Error::Record);
        }
        let mut bytes = vec![0; size];
        coinbase
            .zcash_serialize(bytes.as_mut_slice())
            .map_err(|_| Error::Record)?;
        let (id, offset) = record(&bytes, coinbase.version(), height)?;
        Ok(Self { bytes, id, offset })
    }

    fn signature(&self) -> [u8; 64] {
        self.bytes[self.offset..self.offset + 64]
            .try_into()
            .expect("parsed signature slot")
    }

    fn message(
        &self,
        block: &Block,
        height: Height,
        chain_id: &[u8; 32],
        roster_digest: &[u8; 32],
    ) -> Result<[u8; 32], Error> {
        let mut body = Sha256::new();
        let count =
            CompactSizeMessage::try_from(block.transactions.len()).map_err(|_| Error::Record)?;
        count
            .zcash_serialize(&mut body)
            .map_err(|_| Error::Record)?;
        body.update(&self.bytes[..self.offset]);
        body.update([0; 64]);
        body.update(&self.bytes[self.offset + 64..]);
        for tx in &block.transactions[1..] {
            tx.zcash_serialize(&mut body).map_err(|_| Error::Record)?;
        }

        let h = &block.header;
        let timestamp = u32::try_from(h.time.timestamp()).map_err(|_| Error::Record)?;
        let digest = Sha256::new()
            .chain_update(RULE.as_bytes())
            .chain_update([0])
            .chain_update(chain_id)
            .chain_update(roster_digest)
            .chain_update(height.0.to_le_bytes())
            .chain_update(h.version.to_le_bytes())
            .chain_update(h.previous_block_hash.0)
            .chain_update(timestamp.to_le_bytes())
            .chain_update(h.difficulty_threshold.0.to_le_bytes())
            .chain_update(body.finalize())
            .finalize();
        Ok(digest.into())
    }
}


