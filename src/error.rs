// TODO rewrite Error values with an aim to better fit the library's intended purpose
#[derive(Debug)]
pub enum Error {
    // BIP-32
    InvalidMasterKey,
    InvalidExtendedKey,
    InvalidChecksum,
    InvalidVersion,
    InvalidDepth,
    InvalidParentKey,
    InvalidIndex,
    InvalidDerivation,
    InvalidChildKey,
    InvalidScalar,
    InvalidBase58,
    InvalidDerivationPath,

    // BIP-39
    InvalidEntropy,
    InvalidEntropyChecksum,
    InvalidWordlist,
    InvalidLanguage,
    InvalidSeed,
}

pub type Result<T> = std::result::Result<T, Error>;
