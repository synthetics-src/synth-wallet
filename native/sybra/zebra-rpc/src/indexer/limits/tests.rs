//! Indexer response lifetime checks using the server's pinned gRPC encoder.

use super::*;
use futures::{stream, StreamExt};
use hyper::body::Buf;
use tonic::codec::{Codec, EncodeBody};
use tonic_prost::ProstCodec;
use zebra_chain::serialization::ZcashDeserializeInto;

fn small_limits() -> Limits {
    Limits {
        subscriptions: Arc::new(Semaphore::new(1)),
        blocks: Arc::new(Semaphore::new(2)),
    }
}

fn block() -> block::Block {
    let data = include_str!("../../../../zebra-test/src/vectors/block-main-0-000-001.txt");
    hex::decode(data.trim())
        .unwrap()
        .as_slice()
        .zcash_deserialize_into()
        .unwrap()
}

#[tokio::test]
async fn encoded_batch_follows_the_last_transport_slice() {
    let limits = small_limits();
    let budget = limits.subscribe().unwrap();
    let block = block();
    let messages = stream::iter(0..2).map({
        let encoding = budget.clone();
        let slots = limits.blocks.clone();
        move |_| {
            let permit = slots.clone().try_acquire_owned().unwrap();
            encoding.block(permit, block.hash(), &block)
        }
    });
    let encoder = ProstCodec::<BlockAndHash, BlockAndHash>::default().encoder();
    let encoded = EncodeBody::new_server(encoder, messages, None, Default::default(), None);
    let mut response = hyper::Response::new(Body::new(encoded));
    response.extensions_mut().insert(budget);
    let mut body = account_body(response).into_body();
    assert_eq!(limits.blocks.available_permits(), 2);
    let frame = body.frame().await.unwrap().unwrap();
    let mut data = frame.into_data().unwrap();
    // Two ordinary blocks fit in one frame with the pinned codec.
    assert_eq!(limits.blocks.available_permits(), 0);
    let slice = data.copy_to_bytes(5);
    drop(data);
    drop(body);
    assert_eq!(limits.blocks.available_permits(), 0);
    assert!(limits.subscribe().is_err());
    drop(slice);
    assert_eq!(limits.blocks.available_permits(), 2);
    assert!(limits.subscribe().is_ok());
}

#[test]
fn unread_response_releases_its_reservations_on_cancellation() {
    let limits = small_limits();
    let budget = limits.subscribe().unwrap();
    let block = block();
    let permit = limits.blocks.clone().try_acquire_owned().unwrap();
    let response = budget.response(budget.block(permit, block.hash(), &block).unwrap());
    drop(budget);
    assert_eq!(limits.blocks.available_permits(), 1);
    assert_eq!(
        limits.subscribe().err().unwrap().code(),
        tonic::Code::ResourceExhausted
    );
    drop(response);
    assert_eq!(limits.blocks.available_permits(), 2);
    assert!(limits.subscribe().is_ok());
}

#[tokio::test]
async fn unary_reservation_covers_body_and_data_independently() {
    let slots = Arc::new(Semaphore::new(1));
    let budget = ResponseBudget::holding(slots.clone().try_acquire_owned().unwrap());
    let block = block();
    let message = encode_block(block.hash(), &block).unwrap();
    let encoder = ProstCodec::<BlockAndHash, BlockAndHash>::default().encoder();
    let encoded = EncodeBody::new_server(encoder, stream::iter([Ok(message)]), None, Default::default(), None);
    let mut response = hyper::Response::new(Body::new(encoded));
    response.extensions_mut().insert(budget);
    let mut body = account_body(response).into_body();
    let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
    drop(data);
    assert_eq!(slots.available_permits(), 0);
    drop(body);
    assert_eq!(slots.available_permits(), 1);
}
