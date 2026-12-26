//! Fixed RandomX-v1 proof-of-work profile for the isolated development chain.
//!
//! Block identifiers remain SHA256d. A committed RandomX header carries its raw
//! 32-byte result, and the target applies to BLAKE2b-256(header_prefix || result).

use std::{
    collections::VecDeque,
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::{
    block::{self, Header, Height},
    serialization::ZcashSerialize,
    work::difficulty::{ExpandedDifficulty, U256},
};

#[cfg(test)]
use crate::work::equihash::Solution;

/// Length of the canonical header prefix, including the full nonce.
pub const INPUT_LENGTH: usize = 140;
/// Exact domain bytes, including the final NUL.
pub const KEY_DOMAIN: &[u8] = b"SYNTH/RandomX/key/v1\0";
/// Number of blocks between seed changes.
pub const SEED_EPOCH_BLOCKS: u32 = 2048;
/// Number of completed blocks between a seed block and its first use.
pub const SEED_EPOCH_LAG: u32 = 64;
const MAX_CACHED_KEYS: usize = 2;
const MAX_QUEUED_HASHES: usize = 16;
const WORKER_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Fully resolved, immutable consensus profile. Every field is serialized into
/// network/wallet identity; configured values must equal this version's defaults.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    /// Complete algorithm/profile identifier.
    pub profile_id: String,
    /// First RandomX height; the exact configured genesis is the sole legacy anchor.
    pub activation_height: Height,
    /// Explicit VM algorithm version, independent of CPU acceleration flags.
    pub vm_version: u32,
    /// Upstream parameter profile (no custom salt or memory reduction).
    pub configuration: String,
    /// Seed interval in blocks.
    pub seed_epoch_blocks: u32,
    /// Seed delay in blocks; the formula additionally subtracts one.
    pub seed_epoch_lag: u32,
    /// Exact domain bytes encoded as hex, including NUL.
    pub key_domain_hex: String,
    /// Exact 32-byte chain identity, hex encoded for configuration.
    pub chain_id_hex: String,
    /// Exact proof input format.
    pub input_format: String,
    /// Canonical raw-hash witness size.
    pub solution_bytes: u32,
    /// Exact digest and target byte-order definition.
    pub target_digest: String,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            profile_id: crate::parameters::kallima_official::REGISTRATION.work_profile.to_owned(),
            activation_height: Height(1),
            vm_version: 1,
            configuration: "upstream-default-argon-salt-RandomX03".to_owned(),
            seed_epoch_blocks: SEED_EPOCH_BLOCKS,
            seed_epoch_lag: SEED_EPOCH_LAG,
            key_domain_hex: hex::encode(KEY_DOMAIN),
            chain_id_hex: hex::encode(crate::parameters::kallima_official::REGISTRATION.work_chain_id),
            input_format: "canonical-zcash-header-prefix-140-full-nonce".to_owned(),
            solution_bytes: 32,
            target_digest: "BLAKE2b-256(H||RandomX-v1(K,H));unsigned-little-endian".to_owned(),
        }
    }
}

impl Rules {
    /// Keep the banked algorithm and bind it to the selected registration.
    pub fn for_kallima(registration: &crate::parameters::kallima_registration::Registration) -> Self {
        Self {
            profile_id: registration.work_profile.to_owned(),
            chain_id_hex: hex::encode(registration.work_chain_id),
            ..Self::default()
        }
    }

    /// Only compiled, complete profiles are accepted.
    pub fn is_supported(&self) -> bool {
        crate::parameters::kallima_official::LAUNCH.is_some()
            && self == &Self::for_kallima(&crate::parameters::kallima_official::REGISTRATION)
    }

    /// Stable algorithm/profile label for mining RPCs.
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Whether RandomX work is required at this height.
    pub fn is_active(&self, height: Height) -> bool {
        height >= self.activation_height
    }

    /// Derives the key from an authenticated seed ancestor's internal hash bytes.
    pub fn key(&self, seed_block_hash: block::Hash) -> [u8; 32] {
        epoch_key(&crate::parameters::kallima_official::REGISTRATION.work_chain_id, seed_block_hash)
    }
}

/// Hashes the resolved chain identity with the seed block in internal byte order.
pub(crate) fn epoch_key(chain_id: &[u8; 32], seed_block_hash: block::Hash) -> [u8; 32] {
    Sha256::new()
        .chain_update(KEY_DOMAIN)
        .chain_update(chain_id)
        .chain_update(seed_block_hash.0)
        .finalize()
        .into()
}

/// Seed height, with an explicit 2112/2113 transition convention.
pub fn seed_height(height: Height) -> Height {
    Height(height.0.saturating_sub(SEED_EPOCH_LAG + 1) / SEED_EPOCH_BLOCKS * SEED_EPOCH_BLOCKS)
}

/// Canonical work input. All nonce bytes are included; witness framing is excluded.
pub fn input(header: &Header) -> [u8; INPUT_LENGTH] {
    let mut bytes = Vec::with_capacity(Header::SERIALIZED_SIZE);
    header
        .zcash_serialize(&mut bytes)
        .expect("serialization into a vector cannot fail");
    bytes[..INPUT_LENGTH]
        .try_into()
        .expect("every header has the fixed 140-byte prefix")
}

/// A target digest, deliberately separate from the SHA256d block identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowHash(pub [u8; 32]);

impl PowHash {
    /// Compares the digest as an unsigned 256-bit little-endian integer.
    pub fn meets_target(self, target: ExpandedDifficulty) -> bool {
        U256::from_little_endian(&self.0) <= U256::from(target)
    }
}

/// Upstream's commitment construction with a 32-byte BLAKE2b output parameter.
pub fn commitment(input: &[u8; INPUT_LENGTH], raw_hash: &[u8; 32]) -> PowHash {
    let mut state = blake2b_simd::Params::new().hash_length(32).to_state();
    state.update(input);
    state.update(raw_hash);
    PowHash(
        state
            .finalize()
            .as_bytes()
            .try_into()
            .expect("BLAKE2b output length is configured as 32"),
    )
}

/// Distinguishes peer-invalid proofs from local inability to execute verification.
#[derive(Clone, Debug, thiserror::Error)]
pub enum Error {
    /// The network requires an exact 32-byte witness.
    #[error("RandomX solution must be exactly 32 bytes")]
    SolutionLength,
    /// The compact target is invalid.
    #[error("invalid RandomX compact difficulty")]
    InvalidTarget,
    /// The claimed commitment exceeds the header's target.
    #[error("RandomX commitment exceeds target")]
    AboveTarget,
    /// The transmitted witness differs from recomputation.
    #[error("RandomX witness does not match the computed hash")]
    WitnessMismatch,
    /// A local allocation/VM error, never a peer fault.
    #[error("local RandomX execution failure: {0}")]
    Execution(#[from] zebra_randomx::Error),
    /// Work admission is full; callers may retry without banning peers.
    #[error("RandomX worker queue is full")]
    Busy,
    /// The worker could not start, stopped or exceeded a bounded wait.
    #[error("RandomX worker unavailable")]
    WorkerUnavailable,
    /// Runtime known-answer test found a wrong implementation/configuration.
    #[error("RandomX v1 startup known-answer test failed")]
    SelfTest,
}

impl Error {
    /// A local resource interruption can be retried without attributing fault to a peer.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Busy
                | Self::WorkerUnavailable
                | Self::Execution(zebra_randomx::Error::Allocation(_))
        )
    }

    /// Whether the error reflects the local executor rather than an invalid proof.
    pub fn is_local_failure(&self) -> bool {
        matches!(
            self,
            Self::Execution(_) | Self::Busy | Self::WorkerUnavailable | Self::SelfTest
        )
    }
}

/// Performs only format and cheap commitment admission checks, not proof validation.
pub fn check_claimed_work(header: &Header) -> Result<(), Error> {
    let witness = header
        .solution
        .randomx_witness()
        .ok_or(Error::SolutionLength)?;
    let target = header
        .difficulty_threshold
        .to_expanded()
        .ok_or(Error::InvalidTarget)?;
    if !commitment(&input(header), witness).meets_target(target) {
        return Err(Error::AboveTarget);
    }
    Ok(())
}

/// Fully verifies a header using a key resolved from its own validated ancestry.
/// Call from a bounded blocking context, not an async executor or state lock.
pub fn verify(header: &Header, key: &[u8; 32]) -> Result<(), Error> {
    check_claimed_work(header)?;
    let raw = hash(key, &input(header))?;
    if header.solution.randomx_witness() != Some(&raw) {
        return Err(Error::WitnessMismatch);
    }
    Ok(())
}

struct Request {
    key: [u8; 32],
    input: [u8; INPUT_LENGTH],
    result: mpsc::SyncSender<Result<[u8; 32], Error>>,
}

type Sender = Arc<mpsc::SyncSender<Request>>;
enum WorkerState {
    New,
    Ready(Sender),
    RetryAt(Instant),
    Incompatible,
}
static WORKER: Mutex<WorkerState> = Mutex::new(WorkerState::New);

fn worker() -> Result<Sender, Error> {
    let mut state = WORKER.lock().map_err(|_| Error::WorkerUnavailable)?;
    match &*state {
        WorkerState::Ready(sender) => return Ok(sender.clone()),
        WorkerState::Incompatible => return Err(Error::SelfTest),
        WorkerState::RetryAt(time) if *time > Instant::now() => return Err(Error::Busy),
        _ => {}
    }
    match start_worker() {
        Ok(sender) => {
            let sender = Arc::new(sender);
            *state = WorkerState::Ready(sender.clone());
            Ok(sender)
        }
        Err(error) => {
            *state = if matches!(error, Error::SelfTest) {
                WorkerState::Incompatible
            } else {
                WorkerState::RetryAt(Instant::now() + WORKER_RETRY_DELAY)
            };
            Err(error)
        }
    }
}

fn disconnected(sender: &Sender) -> Error {
    if let Ok(mut state) = WORKER.lock() {
        if matches!(&*state, WorkerState::Ready(current) if Arc::ptr_eq(current, sender)) {
            *state = WorkerState::RetryAt(Instant::now() + WORKER_RETRY_DELAY);
        }
    }
    Error::WorkerUnavailable
}

/// Qualify the actual verifier backend before external submissions are accepted.
pub fn ensure_backend_ready() -> Result<(), Error> {
    worker().map(drop)
}

fn known_answers() -> Result<(), Error> {
    let mut vm = zebra_randomx::LightVm::new(b"test key 000", zebra_randomx::Mode::Recommended)?;
    for (input, expected) in [
        (
            b"This is a test".as_slice(),
            "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
        ),
        (
            b"Lorem ipsum dolor sit amet".as_slice(),
            "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
        ),
    ] {
        if hex::encode(vm.hash(input)) != expected {
            return Err(Error::SelfTest);
        }
    }
    drop(vm);
    let key = hex::decode("4500ce83519920fdedcd1d0f0990d43cef9c9981e3ce9a8d52a50a0130f1db10")
        .map_err(|_| Error::SelfTest)?;
    let input = hex::decode("04000000382c4a332661c7ed0671f32a34d724619f086c61873bce7c99859dd9920aa6056a6536a799612cefb8d6567109dd41fb954f5ef230f9c1933746e2d5d4671a4f275099112ff22defbc91464e667bdbf4fecd570c088dc301599b5d88a183398c00f1536500210320000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").map_err(|_| Error::SelfTest)?;
    let mut vm = zebra_randomx::LightVm::new(&key, zebra_randomx::Mode::Recommended)?;
    if hex::encode(vm.hash(&input))
        != "613c172937c34887ab07d239a4496e3251071c9270b3db9ea8dc1cfd8791670d"
    {
        return Err(Error::SelfTest);
    }
    Ok(())
}

fn start_worker() -> Result<mpsc::SyncSender<Request>, Error> {
    let (sender, receiver) = mpsc::sync_channel::<Request>(MAX_QUEUED_HASHES);
    let (ready, initialized) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("randomx-verifier".to_owned())
        .spawn(move || {
            let status = known_answers();
            let failed = status.is_err();
            if ready.send(status).is_err() || failed {
                return;
            }
            let mut caches = VecDeque::<([u8; 32], zebra_randomx::LightVm)>::new();
            let mut retry_key_after: Option<Instant> = None;
            while let Ok(request) = receiver.recv() {
                let result = (|| {
                    let vm = if let Some(position) =
                        caches.iter().position(|(key, _)| key == &request.key)
                    {
                        caches
                            .remove(position)
                            .expect("position came from this deque")
                    } else {
                        if retry_key_after.is_some_and(|time| Instant::now() < time) {
                            return Err(Error::Busy);
                        }
                        // Evict before allocation so in-progress construction counts toward the cache budget.
                        if caches.len() == MAX_CACHED_KEYS {
                            caches.pop_back();
                        }
                        match zebra_randomx::LightVm::new(
                            &request.key,
                            zebra_randomx::Mode::Recommended,
                        ) {
                            Ok(vm) => {
                                retry_key_after = None;
                                (request.key, vm)
                            }
                            Err(error) => {
                                retry_key_after = Some(Instant::now() + WORKER_RETRY_DELAY);
                                return Err(error.into());
                            }
                        }
                    };
                    caches.push_front(vm);
                    Ok(caches
                        .front_mut()
                        .expect("cache just inserted")
                        .1
                        .hash(&request.input))
                })();
                // A timed-out/cancelled caller cannot block or kill the worker.
                let _ = request.result.try_send(result);
            }
        })
        .map_err(|_| Error::WorkerUnavailable)?;
    initialized.recv().map_err(|_| Error::WorkerUnavailable)??;
    Ok(sender)
}

/// Evaluates v1 on a dedicated owner thread with bounded queue and cache memory.
pub fn hash(key: &[u8; 32], input: &[u8; INPUT_LENGTH]) -> Result<[u8; 32], Error> {
    let sender = worker()?;
    let (result, receive) = mpsc::sync_channel(1);
    sender
        .try_send(Request {
            key: *key,
            input: *input,
            result,
        })
        .map_err(|error| match error {
            mpsc::TrySendError::Full(_) => Error::Busy,
            mpsc::TrySendError::Disconnected(_) => disconnected(&sender),
        })?;
    receive.recv().map_err(|_| disconnected(&sender))?
}


