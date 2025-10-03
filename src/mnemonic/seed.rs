use ring::pbkdf2::{self, PBKDF2_HMAC_SHA512};
use unicode_normalization::UnicodeNormalization;

use std::num::NonZeroU32;

use crate::error::Error;
use crate::mnemonic::Mnemonic;

pub struct Seed {
    value: [u8; 64],
}

impl Seed {
    pub fn new(mnemonic: Mnemonic, passphrase: Option<&str>) -> Self {
        let mut key: [u8; 64] = [0x0; 64];
        let iterations = NonZeroU32::new(2048).expect("PBKDF2 iterations");
        let salt = ("mnemonic".to_string() + passphrase.unwrap_or(""))
            .nfkd()
            .collect::<String>()
            .into_bytes();
        let password = mnemonic.as_bytes();

        // Derive a 512-bit key from the PBKDF2 HMAC-512 hash of the mnemonic as a password, and (mnemonic +
        // passphrase) as the salt.
        pbkdf2::derive(PBKDF2_HMAC_SHA512, iterations, &salt, &password, &mut key);

        Self { value: key }
    }
}

impl AsRef<[u8]> for Seed {
    fn as_ref(&self) -> &[u8] {
        &self.value
    }
}

impl TryFrom<&[u8]> for Seed {
    type Error = Error;
    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes = value.get(0..64).ok_or(Error::InvalidSeed)?;
        Ok(Self {
            value: bytes.try_into().map_err(|_| Error::InvalidSeed)?,
        })
    }
}
