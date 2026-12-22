use std::collections::HashMap;

use base64::prelude::*;
use rand::prelude::*;
use serde::{Deserialize, Serialize};

use crate::eff_large_wordlist::EFF_LARGE_WORDLIST;
/// The key is the name of the Secret, not to be confused with `Secret.name`
pub type Secrets = HashMap<String, Secret>;

#[derive(Debug, Serialize, Deserialize)]
pub struct Secret {
    /// this is not the name of the Secret. This is the name of the file
    /// Name of the file used in `yeet.secretsDir`
    pub name: String,

    /// Path where the decrypted secret is installed.
    pub path: String,

    /// Permissions mode of the decrypted secret in a format understood by chmod.
    pub mode: String,

    /// User of the decrypted secret.
    pub owner: String,

    /// Group of the decrypted secret.
    pub group: String,

    /// symlinking secrets to their destination
    /// Else they get copied to their destination
    pub symlink: bool,

    /// length of the generated secret.
    /// Default is 32 bytes
    /// Ignored if format is None
    #[serde(alias = "bytes")]
    pub length: usize,

    /// Format to generate
    pub format: Option<Format>,

    /// Secret template
    pub template: Option<String>,
}

impl Secret {
    #[must_use]
    pub fn is_generated(&self) -> bool {
        self.format.is_some()
    }

    /// create a secret based on the length and format
    #[must_use]
    pub fn generate(&self) -> Option<Vec<u8>> {
        self.format
            .as_ref()
            .map(|format| format.generate(self.length))
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Base64,
    Hex,
    /// Uses the EFF large wordlist
    Wordlist,
}

impl Format {
    /// create random data in this format.
    /// `length` is the number of random bytes, or the number of words for a wordlist
    #[must_use]
    pub fn generate(&self, length: usize) -> Vec<u8> {
        match self {
            Format::Base64 => {
                let mut data = vec![0; length];
                rand::rng().fill_bytes(&mut data);
                BASE64_STANDARD.encode(data).into_bytes()
            }
            Format::Hex => {
                let mut data = vec![0; length];
                rand::rng().fill_bytes(&mut data);
                data.iter()
                    .flat_map(|byte| format!("{byte:X}").into_bytes())
                    .collect::<Vec<_>>()
            }
            Format::Wordlist => {
                let mut wordlist = String::new();
                for _ in 0..length {
                    let i = rand::rng().random_range(0..EFF_LARGE_WORDLIST.len());
                    wordlist.push_str(EFF_LARGE_WORDLIST[i]);
                    wordlist.push(' ');
                }
                wordlist.pop(); // remove the last ' '
                wordlist.into_bytes()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_words() {
        // enough words to hit every index of the list, including the last one
        let words = Format::Wordlist.generate(100_000);
        let words = String::from_utf8(words).unwrap();
        assert_eq!(words.split(' ').count(), 100_000);
        assert!(words.split(' ').any(|word| word == "zoom"));
    }

    #[test]
    fn nothing_generated() {
        assert_eq!(Format::Wordlist.generate(0), b"");
        assert_eq!(Format::Hex.generate(0), b"");
        assert_eq!(Format::Base64.generate(0), b"");
    }
}
