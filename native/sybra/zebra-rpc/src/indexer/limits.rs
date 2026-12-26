//! Server-wide admission and accounting for indexer responses.

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use http_body_util::BodyExt;
use hyper::body::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::{body::Body, Response, Status};
use zebra_chain::{
    block,
    serialization::{BytesInDisplayOrder, ZcashSerialize},
};

use super::BlockAndHash;

const SUBSCRIPTIONS: usize = 20;
const BLOCK_BUDGET: usize = 32 * 1024 * 1024;
// A logical payload reservation covers the raw block and its hash, and a
// simultaneous framed protobuf copy. Both fit in 2 MiB including framing.
const BLOCK_CHARGE: usize = 4 * 1024 * 1024;
const _: () = assert!(block::MAX_BLOCK_BYTES + 64 <= (BLOCK_CHARGE / 2) as u64);

pub(super) struct Limits {
    subscriptions: Arc<Semaphore>,
    pub(super) blocks: Arc<Semaphore>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            subscriptions: Arc::new(Semaphore::new(SUBSCRIPTIONS)),
            blocks: Arc::new(Semaphore::new(BLOCK_BUDGET / BLOCK_CHARGE)),
        }
    }
}

impl Limits {
    pub(super) fn subscribe(&self) -> Result<ResponseBudget, Status> {
        let slot = self
            .subscriptions
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("indexer subscription limit reached"))?;
        Ok(ResponseBudget::holding(slot))
    }
}

#[derive(Clone)]
pub(super) struct ResponseBudget {
    // For subscriptions, the producer and body share the admission slot.
    // A unary block uses its block reservation as the lifetime slot instead.
    pub(super) lifetime: Arc<OwnedSemaphorePermit>,
    encoding: Arc<Mutex<Vec<OwnedSemaphorePermit>>>,
}

impl ResponseBudget {
    pub(super) fn holding(slot: OwnedSemaphorePermit) -> Self {
        Self {
            lifetime: Arc::new(slot),
            encoding: Default::default(),
        }
    }

    pub(super) fn response<T>(&self, value: T) -> Response<T> {
        let mut response = Response::new(value);
        response.extensions_mut().insert(self.clone());
        response
    }

    pub(super) fn block(
        &self,
        permit: OwnedSemaphorePermit,
        hash: block::Hash,
        block: &block::Block,
    ) -> Result<BlockAndHash, Status> {
        let message = encode_block(hash, block)?;
        self.encoding
            .lock()
            .expect("exclusive block accounting")
            .push(permit);
        Ok(message)
    }

    fn frame(&self, data: Bytes) -> Bytes {
        // Tonic encodes one or more ready messages in each data frame. All
        // reservations accumulated while polling that frame follow its bytes,
        // including HTTP/2 slices retained after the response body is dropped.
        let mut encoding = self.encoding.lock().expect("exclusive block accounting");
        let blocks = std::mem::take(&mut *encoding);
        Bytes::from_owner(FrameOwner {
            data,
            _blocks: blocks,
            _lifetime: self.lifetime.clone(),
        })
    }
}

pub(super) fn encode_block(hash: block::Hash, block: &block::Block) -> Result<BlockAndHash, Status> {
    let mut data = BlockWriter(Vec::new());
    block
        .zcash_serialize(&mut data)
        .map_err(|_| Status::internal("could not encode indexer block"))?;
    Ok(BlockAndHash {
        hash: hash.bytes_in_display_order().to_vec(),
        data: data.0,
    })
}

struct BlockWriter(Vec<u8>);

impl Write for BlockWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > block::MAX_BLOCK_BYTES as usize - self.0.len() {
            return Err(io::Error::other("indexer block exceeds consensus size"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FrameOwner {
    data: Bytes,
    _blocks: Vec<OwnedSemaphorePermit>,
    _lifetime: Arc<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for FrameOwner {
    fn as_ref(&self) -> &[u8] {
        self.data.as_ref()
    }
}

pub(super) fn account_body(mut response: hyper::Response<Body>) -> hyper::Response<Body> {
    match response.extensions_mut().remove::<ResponseBudget>() {
        Some(budget) => response.map(|body| {
            Body::new(body.map_frame(move |frame| frame.map_data(|data| budget.frame(data))))
        }),
        None => response,
    }
}

#[cfg(test)]
mod tests;
