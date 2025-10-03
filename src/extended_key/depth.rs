#[derive(Debug, Copy, Clone)]
pub struct Depth(u8);

impl Depth {
    const MASTER_KEY: u8 = 0x00;

    pub const fn master_key() -> Self {
        Self(Self::MASTER_KEY)
    }

    pub fn increment(&self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    pub fn value(&self) -> &u8 {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == Self::MASTER_KEY
    }
}

impl From<u8> for Depth {
    fn from(value: u8) -> Self {
        Self(value)
    }
}
