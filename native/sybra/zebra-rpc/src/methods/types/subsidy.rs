//! Types for the `getblocksubsidy` RPC.

use crate::payment_address::{TransparentAddress, WireKind};
use derive_getters::Getters;
use serde::{Deserialize, Serialize};
use zebra_chain::{
    amount::{Amount, NonNegative},
    parameters::subsidy::FundingStreamReceiver,
    transparent,
};

use super::zec::Zec;

/// A response to a `getblocksubsidy` RPC request
#[derive(Clone, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize, Getters)]
pub struct GetBlockSubsidyResponse {
    /// An array of funding stream descriptions.
    /// Empty arrays are omitted on the wire and deserialize as empty.
    #[serde(
        default,
        rename = "fundingstreams",
        skip_serializing_if = "FundingStreams::is_empty"
    )]
    #[getter(skip)]
    pub(crate) funding_streams: FundingStreams,

    /// An array of lockbox stream descriptions.
    /// Empty arrays are omitted on the wire and deserialize as empty.
    #[serde(
        default,
        rename = "lockboxstreams",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub(crate) lockbox_streams: Vec<FundingStream>,

    /// The mining reward amount in ZEC.
    ///
    /// This does not include the miner fee.
    #[getter(copy)]
    pub(crate) miner: Zec<NonNegative>,

    /// The founders' reward amount in ZEC.
    ///
    /// Zebra returns an error when asked for founders reward heights,
    /// because it checkpoints those blocks instead.
    #[getter(copy)]
    pub(crate) founders: Zec<NonNegative>,

    /// The total funding stream amount in ZEC.
    #[serde(rename = "fundingstreamstotal")]
    #[getter(copy)]
    pub(crate) funding_streams_total: Zec<NonNegative>,

    /// The total lockbox stream amount in ZEC.
    #[serde(rename = "lockboxtotal")]
    #[getter(copy)]
    pub(crate) lockbox_total: Zec<NonNegative>,

    /// The total block subsidy amount in ZEC.
    ///
    /// This does not include the miner fee.
    #[serde(rename = "totalblocksubsidy")]
    #[getter(copy)]
    pub(crate) total_block_subsidy: Zec<NonNegative>,
}

impl GetBlockSubsidyResponse {
    /// Construct a subsidy response from its typed financial values.
    pub fn new(
        funding_streams: Vec<FundingStream>,
        lockbox_streams: Vec<FundingStream>,
        miner: Zec<NonNegative>,
        founders: Zec<NonNegative>,
        funding_streams_total: Zec<NonNegative>,
        lockbox_total: Zec<NonNegative>,
        total_block_subsidy: Zec<NonNegative>,
    ) -> Self {
        Self {
            funding_streams: funding_streams.into(),
            lockbox_streams,
            miner,
            founders,
            funding_streams_total,
            lockbox_total,
            total_block_subsidy,
        }
    }

    /// The funding streams with native binary recipient addresses.
    pub fn funding_streams(&self) -> &Vec<FundingStream> {
        &self.funding_streams.rows
    }
}

/// Preserve the native address API and apply the response's selected encoding only on the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FundingStreams {
    rows: Vec<FundingStream>,
    kind: WireKind,
}

impl FundingStreams {
    pub(crate) fn for_network(
        rows: Vec<FundingStream>,
        network: &zebra_chain::parameters::Network,
    ) -> Self {
        let kind = if rows.iter().any(|row| row.address.is_some()) {
            WireKind::for_network(network)
        } else {
            WireKind::Standard
        };
        Self { rows, kind }
    }

    fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

impl From<Vec<FundingStream>> for FundingStreams {
    fn from(rows: Vec<FundingStream>) -> Self {
        Self {
            rows,
            kind: WireKind::Standard,
        }
    }
}

impl Serialize for FundingStreams {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.kind == WireKind::Standard {
            return self.rows.serialize(serializer);
        }
        serializer.collect_seq(
            self.rows
                .iter()
                .cloned()
                .map(|s| s.map_address(|a| TransparentAddress::with_kind(a, self.kind))),
        )
    }
}

impl<'de> Deserialize<'de> for FundingStreams {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = Vec::<FundingStream<TransparentAddress>>::deserialize(deserializer)?;
        let mut kinds = wire
            .iter()
            .filter_map(|s| s.address.map(|a| a.kind()));
        let kind = kinds.next().unwrap_or_default();
        if kinds.any(|other| other != kind) {
            return Err(serde::de::Error::custom(
                "mixed funding-stream address encodings",
            ));
        }
        let rows = wire
            .into_iter()
            .map(|s| s.map_address(|a| *a.receiver()))
            .collect();
        Ok(Self { rows, kind })
    }
}

#[deprecated(note = "Use `GetBlockSubsidyResponse` instead")]
pub use self::GetBlockSubsidyResponse as BlockSubsidy;

/// A single funding stream's information in a  `getblocksubsidy` RPC request
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Getters)]
pub struct FundingStream<A = transparent::Address> {
    /// A description of the funding stream recipient.
    pub recipient: String,

    /// A URL for the specification of this funding stream.
    pub specification: String,

    /// The funding stream amount in ZEC.
    #[getter(copy)]
    pub value: Zec<NonNegative>,

    /// The funding stream amount in zatoshis.
    #[serde(rename = "valueZat")]
    #[getter(copy)]
    pub value_zat: Amount<NonNegative>,

    /// The transparent or Sapling address of the funding stream recipient.
    ///
    /// The current Zcash funding streams only use transparent addresses,
    /// so Zebra doesn't support Sapling addresses in this RPC.
    ///
    /// This is optional so we can support funding streams with no addresses (lockbox streams).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<A>,
}

impl<A> FundingStream<A> {
    fn map_address<B>(self, render: impl FnOnce(A) -> B) -> FundingStream<B> {
        FundingStream {
            recipient: self.recipient,
            specification: self.specification,
            value: self.value,
            value_zat: self.value_zat,
            address: self.address.map(render),
        }
    }
}

impl FundingStream {
    /// Construct an upstream funding stream response from its binary address.
    pub fn new(
        recipient: String,
        specification: String,
        value: Zec<NonNegative>,
        value_zat: Amount<NonNegative>,
        address: Option<transparent::Address>,
    ) -> Self {
        Self {
            recipient,
            specification,
            value,
            value_zat,
            address,
        }
    }

    /// Convert a `receiver`, `value`, and `address` into a `FundingStream` response.
    pub(crate) fn new_internal(
        is_post_nu6: bool,
        receiver: FundingStreamReceiver,
        value: Amount<NonNegative>,
        address: Option<&transparent::Address>,
    ) -> FundingStream {
        let (name, specification) = receiver.info(is_post_nu6);

        FundingStream {
            recipient: name.to_string(),
            specification: specification.to_string(),
            value: value.into(),
            value_zat: value,
            address: address.copied(),
        }
    }
}


