//! Payment address text at the node boundary. Ledger keys and locking scripts use binary receivers.

use std::{fmt, str::FromStr};
use zcash_address::{ParseError, ZcashAddress};
use zebra_chain::{parameters::Network, transparent::Address};

#[cfg(feature = "kallima-payment-addresses")]
fn enrolled_receiver(text: &str) -> Result<Address, ParseError> {
    let typed = zcash_address::synth::ENROLLED.decode(text)?;
    transparent_receiver(typed).map_err(|_| ParseError::InvalidEncoding)
}

/// Decode payment text using the selected node profile.
pub fn decode(network: &Network, text: &str) -> Result<ZcashAddress, ParseError> {
    #[cfg(feature = "kallima-payment-addresses")]
    if network.is_kallima_official() {
        return zcash_address::synth::ENROLLED.decode(text);
    }
    let _ = network;
    text.parse()
}

/// Render an existing payment receiver using the selected node profile.
pub fn encode(network: &Network, address: &ZcashAddress) -> Result<String, ParseError> {
    #[cfg(feature = "kallima-payment-addresses")]
    if network.is_kallima_official() {
        return zcash_address::synth::ENROLLED.encode(address);
    }
    let _ = network;
    Ok(address.encode())
}

/// Decode a transparent index address according to a chain's verified profile.
pub fn parse_transparent(
    network: &Network,
    text: &str,
) -> Result<Address, zebra_chain::serialization::SerializationError> {
    #[cfg(feature = "kallima-payment-addresses")]
    if network.is_kallima_official() {
        return enrolled_receiver(text).map_err(|_| zebra_chain::serialization::SerializationError::Parse("invalid enrolled transparent address"));
    }
    let _ = network;
    text.parse()
}

#[cfg(feature = "kallima-payment-addresses")]
fn transparent_receiver(
    address: ZcashAddress,
) -> Result<Address, zebra_chain::serialization::SerializationError> {
    match address.convert::<zebra_chain::primitives::Address>() {
        Ok(zebra_chain::primitives::Address::Transparent(receiver)) => Ok(receiver),
        _ => Err(zebra_chain::serialization::SerializationError::Parse(
            "expected transparent address",
        )),
    }
}

/// Address encoding associated with one network response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum WireKind {
    #[default]
    Standard,
    Enrolled,
}

impl WireKind {
    pub(crate) fn for_network(network: &Network) -> Self {
        if cfg!(feature = "kallima-payment-addresses") && network.is_kallima_official() {
            Self::Enrolled
        } else {
            Self::Standard
        }
    }
}

/// A transparent RPC result preserves its binary receiver and selected encoding.
#[derive(Copy, Clone, Debug, Eq, PartialEq, serde_with::SerializeDisplay, serde_with::DeserializeFromStr)]
pub struct TransparentAddress {
    receiver: Address,
    kind: WireKind,
}

impl TransparentAddress {
    /// Construct a result on the selected network.
    pub fn new(receiver: Address, network: &Network) -> Self {
        Self::with_kind(receiver, WireKind::for_network(network))
    }

    pub(crate) fn with_kind(receiver: Address, kind: WireKind) -> Self {
        Self { receiver, kind }
    }

    pub(crate) fn kind(&self) -> WireKind { self.kind }

    /// Return the binary receiver used by the node address index.
    pub fn receiver(&self) -> &Address { &self.receiver }
}

impl From<Address> for TransparentAddress {
    fn from(receiver: Address) -> Self {
        Self::with_kind(receiver, WireKind::Standard)
    }
}

impl fmt::Display for TransparentAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(feature = "kallima-payment-addresses")]
        {
            match self.kind {
                WireKind::Enrolled => {
                    return f.write_str(&zcash_address::synth::ENROLLED.encode(&self.receiver.into()).map_err(|_| fmt::Error)?);
                }
                WireKind::Standard => {}
            }
        }
        self.receiver.fmt(f)
    }
}

impl FromStr for TransparentAddress {
    type Err = zebra_chain::serialization::SerializationError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        #[cfg(feature = "kallima-payment-addresses")]
        {
            if let Ok(receiver) = enrolled_receiver(text) {
                return Ok(Self::with_kind(receiver, WireKind::Enrolled));
            }
        }
        text.parse::<Address>().map(Self::from)
    }
}


