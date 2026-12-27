//! Explicit payment-address encodings for Kallima V2.
//!
//! A caller selects this codec after verifying its network profile. The resulting
//! [`ZcashAddress`] carries the ordinary testnet or mainnet receiver types, which
//! can be used by existing wallet, transaction and ZIP 321 APIs.

use alloc::{string::String, vec::Vec};
use bech32::{Hrp, primitives::decode::CheckedHrpstring};
use zcash_protocol::consensus::NetworkType;

use crate::{
    AddressKind, ParseError, ZcashAddress,
    encoding::encode_b58,
    unified::{self, Bech32mZip316, Container, Revision, private::SealedContainer},
};

/// Selects the public payment-address spelling for one Synth network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentNetwork {
    /// Kallima v2 testnet payment addresses.
    KallimaV2,
    /// Mainnet payment addresses.
    Mainnet,
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../network-settings/", env!("SYNTH_BUILD_PROFILE"), "/address.rs"));

impl PaymentNetwork {
    fn parameters(self) -> (NetworkType, [u8; 2], [u8; 2], &'static str) {
        match self {
            Self::Mainnet => (NetworkType::Main, [0x0e, 0x89], [0x0e, 0x90], "sy"),
            Self::KallimaV2 => (NetworkType::Test, [0x0a, 0x98], [0x0a, 0x9f], "syk2"),
        }
    }

    /// Encodes a P2PKH, P2SH or Revision 0 Unified payment address.
    ///
    /// The typed address must belong to the selected network family. Every R0
    /// receiver and metadata item is preserved, including its original order.
    /// Other revisions and address kinds return an error.
    pub fn encode(self, address: &ZcashAddress) -> Result<String, ParseError> {
        let (net, p2pkh, p2sh, hrp) = self.parameters();
        if address.net != net {
            return Err(ParseError::InvalidEncoding);
        }

        match &address.kind {
            AddressKind::P2pkh(hash) => Ok(encode_b58(p2pkh, hash)),
            AddressKind::P2sh(hash) => Ok(encode_b58(p2sh, hash)),
            AddressKind::Unified(ua) if ua.revision() == Revision::R0 => {
                bech32::encode::<Bech32mZip316>(
                    Hrp::parse_unchecked(hrp),
                    &ua.to_jumbled_bytes(hrp),
                )
                .map_err(|_| ParseError::InvalidEncoding)
            }
            _ => Err(ParseError::InvalidEncoding),
        }
    }

    /// Decodes canonical payment text issued for this network into typed receivers.
    ///
    /// Unified encodings authenticate both the Bech32m HRP and the HRP embedded
    /// inside the F4Jumbled payload. Noncanonical spelling, other networks, and
    /// other types of address return an error.
    pub fn decode(self, text: &str) -> Result<ZcashAddress, ParseError> {
        let (net, p2pkh, p2sh, hrp) = self.parameters();
        let kind = if text
            .strip_prefix(hrp)
            .is_some_and(|tail| tail.starts_with('1'))
        {
            let parsed = CheckedHrpstring::new::<Bech32mZip316>(text)
                .map_err(|_| ParseError::InvalidEncoding)?;
            if parsed.hrp().as_str() != hrp {
                return Err(ParseError::InvalidEncoding);
            }
            let ua = unified::Address::parse_internal(
                hrp,
                parsed.byte_iter().collect::<Vec<_>>(),
                Revision::R0,
            )?;
            let address = ZcashAddress {
                net,
                kind: AddressKind::Unified(ua),
            };
            // A byte iterator discards leftover bits. Require the exact canonical
            // spelling as well, so commitments cannot have a second wire spelling.
            return if self.encode(&address)? == text {
                Ok(address)
            } else {
                Err(ParseError::InvalidEncoding)
            };
        } else {
            // All four version ranges have a fixed 35-character Base58Check spelling.
            if text.len() != 35 {
                return Err(ParseError::InvalidEncoding);
            }
            let data = bs58::decode(text)
                .with_check(None)
                .into_vec()
                .map_err(|_| ParseError::InvalidEncoding)?;
            let raw: [u8; 22] = data.try_into().map_err(|_| ParseError::InvalidEncoding)?;
            let hash = raw[2..].try_into().expect("20-byte hash");
            if raw[..2] == p2pkh {
                AddressKind::P2pkh(hash)
            } else if raw[..2] == p2sh {
                AddressKind::P2sh(hash)
            } else {
                return Err(ParseError::InvalidEncoding);
            }
        };
        Ok(ZcashAddress { net, kind })
    }
}

