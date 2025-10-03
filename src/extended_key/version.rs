use crate::error::Error;

#[derive(Debug, Copy, Clone, PartialEq)]
pub enum Version {
    MainnetPublic,
    MainnetPrivate,
    TestnetPublic,
    TestnetPrivate,
}

impl Version {
    pub fn value(&self) -> [u8; 4] {
        match self {
            Self::MainnetPublic => 0x0488b21e_u32,
            Self::MainnetPrivate => 0x0488ade4_u32,
            Self::TestnetPublic => 0x043587cf_u32,
            Self::TestnetPrivate => 0x04358394_u32,
        }
        .to_be_bytes()
    }

    pub fn is_private_key(&self) -> bool {
        *self == Self::MainnetPrivate || *self == Self::TestnetPrivate
    }

    pub fn is_public_key(&self) -> bool {
        *self == Self::MainnetPublic || *self == Self::TestnetPublic
    }
}

impl TryFrom<[u8; 4]> for Version {
    type Error = Error;
    fn try_from(value: [u8; 4]) -> Result<Self, Self::Error> {
        match u32::from_be_bytes(value) {
            0x0488b21e_u32 => Ok(Self::MainnetPublic),
            0x0488ade4_u32 => Ok(Self::MainnetPrivate),
            0x043587cf_u32 => Ok(Self::TestnetPublic),
            0x04358394_u32 => Ok(Self::TestnetPrivate),
            _ => Err(Error::InvalidVersion),
        }
    }
}
