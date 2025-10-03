use bitvec::{order::Msb0, vec::BitVec, view::BitView};
use sha2::{Digest, Sha256};

use crate::error::Error;

#[derive(Debug)]
pub struct Entropy {
    value: Vec<u8>,
}

impl Entropy {
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    pub fn bit_len(&self) -> usize {
        self.value.len() * 8
    }

    pub fn words(&self) -> usize {
        (self.bit_len() + self.checksum_len()) / 11
    }

    pub fn checksum_len(&self) -> usize {
        self.bit_len() / 32
    }

    pub fn checksum(&self) -> crate::error::Result<BitVec<u8, Msb0>> {
        Sha256::digest(&self.value)
            .view_bits::<Msb0>()
            .get(0..self.checksum_len())
            .map(|v| v.to_bitvec())
            .ok_or(Error::InvalidEntropyChecksum)
    }
}

impl TryFrom<&[u8]> for Entropy {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let bytes = match value.len() {
            16 => &value[0..16],
            20 => &value[0..20],
            24 => &value[0..24],
            28 => &value[0..28],
            32 => &value[0..32],
            _ => return Err(Error::InvalidEntropy),
        };

        Ok(Self {
            value: bytes.to_vec(),
        })
    }
}
