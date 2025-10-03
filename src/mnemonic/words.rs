#[derive(Copy, Clone)]
pub enum Words {
    Twelve = 12,
    Fifteen = 15,
    Eighteen = 18,
    TwentyOne = 21,
    TwentyFour = 24,
}

impl Words {
    pub fn value(&self) -> usize {
        *self as usize
    }

    pub fn entropy(&self) -> usize {
        match *self {
            Self::Twelve => 16,
            Self::Fifteen => 20,
            Self::Eighteen => 24,
            Self::TwentyOne => 28,
            Self::TwentyFour => 32,
        }
    }
}
