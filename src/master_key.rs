use ring::hmac::{self, HMAC_SHA512};

use elliptic_curve::Curve;
use elliptic_curve::bigint::{Encoding, U256, Zero};
use k256::Secp256k1;

use crate::error::Error;
use crate::extended_key::{
    ChainCode, Depth, ExtendedKey, Fingerprint, Index, PrivateKeyBytes, Version,
};

pub struct MasterKey {
    secret_key: [u8; 32],
    chain_code: [u8; 32],
}

impl MasterKey {
    pub fn new<S>(seed: S) -> crate::error::Result<Self>
    where
        S: AsRef<[u8]>,
    {
        let signing_key = hmac::Key::new(HMAC_SHA512, b"Bitcoin seed");
        let tag = hmac::sign(&signing_key, seed.as_ref());

        let (secret_key, chain_code): ([u8; 32], [u8; 32]) = (
            tag.as_ref()[0..32].try_into().unwrap(),
            tag.as_ref()[32..64].try_into().unwrap(),
        );

        let integer = U256::from_be_bytes(secret_key);
        if integer.is_zero().into() || integer >= Secp256k1::ORDER {
            return Err(Error::InvalidMasterKey);
        }

        Ok(Self {
            secret_key,
            chain_code,
        })
    }

    pub fn to_extended_key(self, version: Version) -> ExtendedKey {
        let mut key: [u8; 33] = [0x0; 33];
        key[1..33].copy_from_slice(&self.secret_key);

        ExtendedKey::Private {
            version,
            depth: Depth::master_key(),
            fingerprint: Fingerprint::master_key(),
            index: Index::master_key(),
            chain_code: ChainCode::new(self.chain_code),
            key: PrivateKeyBytes(key),
        }
    }
}
