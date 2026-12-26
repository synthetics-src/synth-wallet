//! Presentation and input boundary for an admitted wallet's payment addresses.
//! Database serialization and key derivation continue to use the consensus network.

use std::hash::{Hash, Hasher};
use transparent::address::TransparentAddress;
use zcash_address::{ParseError, ZcashAddress};
use zcash_keys::{
    address::{Address, UnifiedAddress},
    encoding::AddressCodec,
};
use zcash_protocol::consensus::Parameters;

use crate::network::Network;

/// A registered backend supplies this codec only after validating its paired profile.
#[derive(Debug)]
pub struct PaymentAddressCodec {
    encode: fn(&ZcashAddress) -> Result<String, ParseError>,
    decode: fn(&str) -> Result<ZcashAddress, ParseError>,
}

impl PaymentAddressCodec {
    /// Creates a context-bound public payment codec from the backend's exact SDK.
    pub const fn new(
        encode: fn(&ZcashAddress) -> Result<String, ParseError>,
        decode: fn(&str) -> Result<ZcashAddress, ParseError>,
    ) -> Self {
        Self { encode, decode }
    }
}

// Codec descriptors are static capabilities. Their backing functions do not identify a network.
impl PartialEq for PaymentAddressCodec {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for PaymentAddressCodec {}
impl Hash for PaymentAddressCodec {
    fn hash<H: Hasher>(&self, state: &mut H) {
        std::ptr::hash(self, state)
    }
}

impl Network {
    pub(crate) fn payment_codec(&self) -> Option<&'static PaymentAddressCodec> {
        match self {
            Self::RegisteredKallima { payment_codec, .. } => *payment_codec,
            _ => None,
        }
    }

    pub(crate) fn parse_payment(&self, text: &str) -> Result<ZcashAddress, ParseError> {
        match self.payment_codec() {
            Some(codec) => {
                let addr = (codec.decode)(text)?;
                if self.has_two_value_pools() {
                    match Address::try_from_zcash_address(self, addr.clone()) {
                        Ok(Address::Transparent(_)) => {}
                        Ok(Address::Unified(ua))
                            if ua.orchard().is_some() || ua.transparent().is_some() => {}
                        _ => return Err(ParseError::InvalidEncoding),
                    }
                }
                Ok(addr)
            }
            None => text.parse(),
        }
    }

    pub(crate) fn payment_recipient(&self, text: &str) -> Option<Address> {
        Address::try_from_zcash_address(self, self.parse_payment(text).ok()?).ok()
    }

    pub(crate) fn transparent_recipient(&self, text: &str) -> Option<TransparentAddress> {
        if self.payment_codec().is_none() {
            return TransparentAddress::decode(self, text).ok();
        }
        match self.payment_recipient(text)? {
            Address::Transparent(receiver) => Some(receiver),
            _ => None,
        }
    }

    pub(crate) fn display_payment(&self, address: &ZcashAddress) -> Result<String, ParseError> {
        let Some(codec) = self.payment_codec() else {
            return Ok(address.encode());
        };
        // A bare Sapling receiver has no assigned stand-alone Synth spelling.
        // A one-receiver R0 UA represents its complete original payload.
        if let Ok(Address::Sapling(receiver)) =
            Address::try_from_zcash_address(self, address.clone())
        {
            let ua = UnifiedAddress::from_receivers(None, Some(*receiver), None, None, None)
                .expect("a Sapling receiver can form a single-receiver UA");
            (codec.encode)(&ua.to_zcash_address(self.network_type()))
        } else {
            (codec.encode)(address)
        }
    }

    pub(crate) fn display_transparent(&self, receiver: &TransparentAddress) -> String {
        self.display_payment(&Address::Transparent(*receiver).to_zcash_address(self))
            .expect("the registered payment format covers both standard transparent receiver types")
    }
}
