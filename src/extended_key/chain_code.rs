#[derive(Debug, Clone, Copy)]
pub struct ChainCode([u8; 32]);

impl ChainCode {
    pub fn new(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl AsRef<[u8; 32]> for ChainCode {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for ChainCode {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}
