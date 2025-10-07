pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    ChildKeyDerivation(ChildKeyDerivationError),
    ParseExtendedKey(&'static str),
    WordlistError(WordlistError),
    InvalidEntropy,
    InvalidSeed,
    InvalidMasterKey,
    InvalidDerivationPath(&'static str),
    InvalidVersion,
    InvalidDepth,
    InvalidIndex(&'static str),
    InvalidFingerprint(&'static str),
    InvalidKey(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::ChildKeyDerivation(child_key_derivation_error) =>
                    format!("error deriving child key: {}", child_key_derivation_error),
                Self::ParseExtendedKey(error) => format!("error parsing extended key: {}", error),
                Self::WordlistError(wordlist_error) =>
                    format!("wordlist error: {}", wordlist_error),
                Self::InvalidEntropy => "entropy error: invalid entropy".to_string(),
                Self::InvalidSeed => "seed error: invalid seed".to_string(),
                Self::InvalidMasterKey =>
                    "master key error: invalid master key generated".to_string(),
                Self::InvalidDerivationPath(error) => format!("derivation path error: {}", error),
                Self::InvalidVersion => "version error: invalid version".to_string(),
                Self::InvalidDepth =>
                    "depth error: value must be between 0 and 255 (exclusive)".to_string(),
                Self::InvalidIndex(error) => format!("index error: {}", error).to_string(),
                Self::InvalidFingerprint(error) =>
                    format!("fingerprint error: {}", error).to_string(),
                Self::InvalidKey(error) => format!("key error: {}", error).to_string(),
            }
        )
    }
}

impl std::error::Error for Error {}

#[derive(Debug)]
pub enum ChildKeyDerivationError {
    UndefinedDerivation,
    InvalidChildKey,
}

impl std::fmt::Display for ChildKeyDerivationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::UndefinedDerivation =>
                    "child key derivation is not defined for this type of key",
                Self::InvalidChildKey => "derivated child key is invalid",
            }
        )
    }
}

#[derive(Debug)]
pub enum WordlistError {
    InvalidWordlist,
    InvalidLanguage,
}

impl std::fmt::Display for WordlistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::InvalidWordlist => "wordlist is invalid",
                Self::InvalidLanguage => "language is not supported",
            }
        )
    }
}
