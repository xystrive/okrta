use k256::ecdsa::VerifyingKey;
use ripemd::{Digest, Ripemd160};
use sha2::Digest as Sha2Digest;
use sha2::Sha256;

#[derive(Debug, Clone, Copy)]
pub struct Fingerprint([u8; 4]);

impl Fingerprint {
    const MASTER_KEY: [u8; 4] = [0x0, 0x0, 0x0, 0x0];

    pub const fn master_key() -> Self {
        Self(Self::MASTER_KEY)
    }

    pub fn compute(public_key: VerifyingKey) -> Self {
        // Compute Hash160 of ECDSA public key
        let hash160 = Ripemd160::digest(Sha256::digest(public_key.to_sec1_bytes()));
        let fingerprint = hash160[..4].try_into().expect("fingerprint");

        Self(fingerprint)
    }

    pub fn is_zero(&self) -> bool {
        u32::from_be_bytes(self.0) == 0
    }
}

impl AsRef<[u8]> for Fingerprint {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<[u8; 4]> for Fingerprint {
    fn from(value: [u8; 4]) -> Self {
        Self(value)
    }
}
