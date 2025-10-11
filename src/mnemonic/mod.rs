mod words;
use bitvec::vec::BitVec;
use unicode_normalization::UnicodeNormalization;
pub use words::Words;
mod seed;
pub use seed::Seed;
mod language;
pub use language::Language;
mod entropy;
pub use entropy::Entropy;

use bitvec::{field::BitField, order::Msb0, view::BitView};

use std::fmt::Display;

use crate::error::Error;

#[derive(Debug)]
pub struct Mnemonic {
    value: Vec<String>,
}

impl Mnemonic {
    pub fn new(entropy: Entropy, language: Language) -> crate::error::Result<Self> {
        let checksum = entropy.checksum();

        let mut entropy_checksum_concat: BitVec<u8, Msb0> = BitVec::new();
        entropy_checksum_concat.extend_from_bitslice(entropy.value().view_bits::<Msb0>());
        entropy_checksum_concat.extend_from_bitslice(&checksum);

        let wordlist = language.read_wordlist()?;
        // Encode each pair of 11 bits to an index number
        let index_iter = entropy_checksum_concat
            .chunks_exact(11)
            .map(|bits| bits.load_be::<usize>());

        // Index wordlist and build mnemonic sentence
        let mut mnemonic = Vec::new();
        for index in index_iter {
            let word = wordlist.get(index).ok_or(Error::WordlistError(
                crate::error::WordlistError::InvalidWordlist,
            ))?;
            mnemonic.push(word.nfkd().collect());
        }

        Ok(Self { value: mnemonic })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        self.to_string().into_bytes()
    }
}

impl PartialEq<String> for Mnemonic {
    fn eq(&self, other: &String) -> bool {
        self.to_string().as_str() == other.as_str()
    }
}

impl Display for Mnemonic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.value.join(" "))
    }
}
