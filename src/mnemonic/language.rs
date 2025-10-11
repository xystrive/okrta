use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::str::FromStr;

use crate::error::{Error, WordlistError};

#[derive(Copy, Clone)]
pub enum Language {
    ChineseSimplified,
    ChineseTraditional,
    Czech,
    English,
    French,
    Italian,
    Japanese,
    Korean,
    Portuguese,
    Russian,
    Spanish,
    Turkish,
    Custom(&'static str),
}

impl Language {
    pub fn wordlist_path(&self) -> PathBuf {
        let filename = match *self {
            Self::ChineseSimplified => "chinese_simplified.txt",
            Self::ChineseTraditional => "chinese_traditional.txt",
            Self::Czech => "czech.txt",
            Self::English => "english.txt",
            Self::French => "french.txt",
            Self::Italian => "italian.txt",
            Self::Japanese => "japanese.txt",
            Self::Korean => "korean.txt",
            Self::Portuguese => "portuguese.txt",
            Self::Russian => "russian.txt",
            Self::Spanish => "spanish.txt",
            Self::Turkish => "turkish.txt",
            Self::Custom(filename) => filename,
        };

        let mut working_dir = std::env::current_dir().expect("current working directory");
        working_dir.push("wordlists");
        working_dir.push(filename);
        working_dir
    }

    pub fn read_wordlist(&self) -> crate::error::Result<Vec<String>> {
        let path = self.wordlist_path();
        let file =
            File::open(path).map_err(|_| Error::WordlistError(WordlistError::InvalidWordlist))?;
        let lines: Vec<String> = BufReader::new(file)
            .lines()
            .map(|line| line.expect("wordlist line"))
            .collect();

        Ok(lines)
    }
}

impl FromStr for Language {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let language = match value.to_lowercase().as_ref() {
            "chinese_simplified" => Self::ChineseSimplified,
            "chinese_traditional" => Self::ChineseTraditional,
            "czech" => Self::Czech,
            "english" => Self::English,
            "french" => Self::French,
            "italian" => Self::Italian,
            "japanese" => Self::Japanese,
            "korean" => Self::Korean,
            "portuguese" => Self::Portuguese,
            "russian" => Self::Russian,
            "spanish" => Self::Spanish,
            "turkish" => Self::Turkish,
            _ => return Err(Error::WordlistError(WordlistError::InvalidLanguage)),
        };

        Ok(language)
    }
}
