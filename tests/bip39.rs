use hex::ToHex;
use serde::Deserialize;
use unicode_normalization::UnicodeNormalization;

use std::str::FromStr;

use okrta::{Entropy, Language, MasterKey, Mnemonic, Seed};

#[derive(Deserialize)]
struct TestVector {
    pub language: String,
    pub entropy: String,
    pub mnemonic: String,
    pub passphrase: String,
    pub seed: String,
    pub xprv: String,
}

#[test]
pub fn test_valid_vectors_bip39() {
    let contents = std::fs::read("./vectors/BIP39_vectors.json").expect("read bip39 test vectors");
    let vectors: Vec<TestVector> =
        serde_json::from_slice(&contents).expect("deserialize test vectors");

    vectors.into_iter().for_each(|vector| {
        let entropy: Entropy = hex::decode(vector.entropy)
            .expect("decode hex entropy")
            .as_slice()
            .try_into()
            .expect("entropy");

        let language: Language = Language::from_str(&vector.language).expect("language");
        let mnemonic: Mnemonic = Mnemonic::new(entropy, language).expect("mnemonic");

        assert_eq!(mnemonic, vector.mnemonic.nfkd().collect());

        let passphrase = vector.passphrase;
        let seed = Seed::new(mnemonic, Some(&passphrase));

        assert_eq!(seed.encode_hex::<String>(), vector.seed);

        let master_key = MasterKey::new(seed).expect("master key");
        let extended_key = master_key.to_extended_key(okrta::Version::MainnetPrivate);

        assert_eq!(extended_key.as_base58(), vector.xprv);
    })
}
