use crate::error::Error;

#[derive(Debug, Copy, Clone)]
pub enum Index {
    // From 0 to (2^31)-1
    Normal(u32),
    // From 2^31 to 2^32
    Hardened(u32),
}

impl Index {
    const MASTER_KEY: u32 = 0x00000000;
    const HARDENED_AT: u32 = 2147483648;

    pub const fn master_key() -> Self {
        Self::Normal(Self::MASTER_KEY)
    }

    pub fn new(value: u32) -> Self {
        if value < (1 << 31) {
            Self::Normal(value)
        } else {
            Self::Hardened(value)
        }
    }

    pub fn value(&self) -> u32 {
        match *self {
            Self::Normal(value) => value,
            Self::Hardened(value) => value,
        }
    }

    pub fn increment(&self) -> Option<Index> {
        match *self {
            Self::Normal(value) => (value != (Self::HARDENED_AT - 1)).then_some(value + 1),
            Self::Hardened(value) => value.checked_add(1),
        }
        .map(Index::new)
    }

    pub fn as_be_bytes(&self) -> [u8; 4] {
        match *self {
            Self::Normal(value) => value,
            Self::Hardened(value) => value,
        }
        .to_be_bytes()
    }

    pub fn is_normal(&self) -> bool {
        match *self {
            Self::Normal(_) => true,
            Self::Hardened(_) => false,
        }
    }

    pub fn is_hardened(&self) -> bool {
        match *self {
            Self::Normal(_) => false,
            Self::Hardened(_) => true,
        }
    }

    pub fn is_zero(&self) -> bool {
        match *self {
            Self::Normal(value) => value == 0,
            Self::Hardened(_) => false,
        }
    }

    pub fn validate(&self) -> crate::error::Result<()> {
        match self {
            Self::Normal(_) => {
                if self.value() >= (1 << 31) {
                    return Err(Error::InvalidIndex);
                }
            }
            Self::Hardened(_) => {
                if self.value() < (1 << 31) {
                    return Err(Error::InvalidIndex);
                }
            }
        }
        Ok(())
    }
}

impl From<[u8; 4]> for Index {
    fn from(value: [u8; 4]) -> Self {
        let value = u32::from_be_bytes(value);
        Self::new(value)
    }
}

// TODO Implement the FromStr trait instead of TryFrom
impl TryFrom<&str> for Index {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        // Check if value is potentially an hardened index
        let (last_char_index, last_char) =
            value.char_indices().last().ok_or(Error::InvalidIndex)?;
        let is_hardened = last_char == '\'' && last_char_index >= 1;

        // Parse index value
        let value = match is_hardened {
            true => value[0..last_char_index].parse::<u32>(),
            false => value.parse::<u32>(),
        }
        .map_err(|_| Error::InvalidIndex)?;

        // Evaluate Index
        match is_hardened {
            // Hardened index
            true => value.checked_add(Self::HARDENED_AT).map(Self::new),
            // Normal index
            false => value.lt(&Self::HARDENED_AT).then_some(Self::new(value)),
        }
        .ok_or(Error::InvalidIndex)
    }
}

impl std::fmt::Display for Index {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Normal(value) => write!(f, "{value}"),
            Self::Hardened(value) => write!(f, "{value}'"),
        }
    }
}
