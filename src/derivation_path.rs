use crate::error::Error;
use crate::extended_key::Index;

#[derive(Default, Debug)]
pub struct DerivationPath {
    segments: Vec<Index>,
}

impl DerivationPath {
    const MASTER_KEY_SEGMENT: &'static str = "m";
    const SEGMENT_SEPARATOR: &'static str = "/";

    pub fn is_master(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn children(&self) -> &[Index] {
        self.segments.as_slice()
    }

    pub fn child(&self) -> Option<&Index> {
        self.segments.last()
    }

    pub fn extend(&self, index: Index) -> Self {
        let mut segments = self.segments.clone();
        segments.push(index);

        Self { segments }
    }
}

impl std::fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.segments.is_empty() {
            true => write!(f, "{}", Self::MASTER_KEY_SEGMENT),
            false => write!(
                f,
                "{}{}",
                Self::MASTER_KEY_SEGMENT,
                self.segments
                    .iter()
                    .map(|v| format!("{}{}", Self::SEGMENT_SEPARATOR, v))
                    .collect::<String>()
            ),
        }
    }
}

use std::str::FromStr;

impl FromStr for DerivationPath {
    type Err = Error;

    fn from_str(str: &str) -> Result<Self, Self::Err> {
        let mut segments = Vec::new();

        let mut segments_iter = str.splitn(256, Self::SEGMENT_SEPARATOR);
        match segments_iter.next() {
            Some(v) => {
                if v != "m" {
                    return Err(Error::InvalidDerivationPath("missing master key segment"));
                }
            }
            None => return Ok(Self::default()),
        }

        // Validate each segment
        segments_iter.try_for_each(|v| {
            let index = Index::from_str(v)?;
            segments.push(index);
            Ok(())
        })?;

        Ok(Self { segments })
    }
}
