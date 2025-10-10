mod version;
pub use version::Version;
mod depth;
pub use depth::Depth;
mod fingerprint;
pub use fingerprint::Fingerprint;
mod index;
pub use index::Index;
mod chain_code;
pub use chain_code::ChainCode;
mod key;
pub use key::{PrivateKeyBytes, PublicKeyBytes};

use base58::{FromBase58, ToBase58};
use elliptic_curve::{
    Group, ScalarPrimitive, SecretKey, bigint::Encoding, ops::MulByGenerator, sec1::ToEncodedPoint,
};
use k256::{NonZeroScalar, ProjectivePoint, Scalar, Secp256k1, U256};
use ring::hmac::{self, HMAC_SHA512};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::error::{ChildKeyDerivationError, Error};

pub enum ExtendedKey {
    Public {
        version: Version,
        depth: Depth,
        fingerprint: Fingerprint,
        index: Index,
        chain_code: ChainCode,
        key: PublicKeyBytes,
    },
    Private {
        version: Version,
        depth: Depth,
        fingerprint: Fingerprint,
        index: Index,
        chain_code: ChainCode,
        key: PrivateKeyBytes,
    },
}

impl ExtendedKey {
    pub fn version(&self) -> &Version {
        match self {
            ExtendedKey::Public { version, .. } => version,
            ExtendedKey::Private { version, .. } => version,
        }
    }

    pub fn depth(&self) -> &Depth {
        match self {
            ExtendedKey::Public { depth, .. } => depth,
            ExtendedKey::Private { depth, .. } => depth,
        }
    }

    pub fn fingerprint(&self) -> &Fingerprint {
        match self {
            ExtendedKey::Public { fingerprint, .. } => fingerprint,
            ExtendedKey::Private { fingerprint, .. } => fingerprint,
        }
    }

    pub fn index(&self) -> &Index {
        match self {
            ExtendedKey::Public { index, .. } => index,
            ExtendedKey::Private { index, .. } => index,
        }
    }

    pub fn chain_code(&self) -> &ChainCode {
        match self {
            ExtendedKey::Public { chain_code, .. } => chain_code,
            ExtendedKey::Private { chain_code, .. } => chain_code,
        }
    }

    pub fn key(&self) -> &[u8] {
        match self {
            ExtendedKey::Public { key, .. } => key.as_ref(),
            ExtendedKey::Private { key, .. } => key.as_ref(),
        }
    }

    pub fn neutered(&self) -> Option<Self> {
        match self {
            ExtendedKey::Public { .. } => None,
            ExtendedKey::Private { key, .. } => Some(Self::Public {
                version: *self.version(),
                depth: *self.depth(),
                fingerprint: *self.fingerprint(),
                index: *self.index(),
                chain_code: *self.chain_code(),
                key: key.into(),
            }),
        }
    }

    pub fn derive_child_key(&self, index: Index) -> crate::error::Result<Self> {
        match (&self, index) {
            (&ExtendedKey::Private { key, .. }, Index::Normal(_)) => {
                self.derive_normal_child_private_key(key, index)
            }
            (&ExtendedKey::Private { key, .. }, Index::Hardened(_)) => {
                self.derive_hardened_child_private_key(key, index)
            }
            (&ExtendedKey::Public { key, .. }, Index::Normal(_)) => {
                self.derive_normal_child_public_key(key, index)
            }
            (&ExtendedKey::Public { key, .. }, Index::Hardened(_)) => Err(
                Error::ChildKeyDerivation(ChildKeyDerivationError::UndefinedDerivation),
            ),
        }
    }

    fn derive_normal_child_private_key(
        &self,
        parent_key_bytes: &PrivateKeyBytes,
        index: Index,
    ) -> crate::error::Result<Self> {
        let parent_key: SecretKey<Secp256k1> = parent_key_bytes.into();

        // Multiply the curve's base point with the parent key scalar, point(p).
        // And serialize point to SEC1's compressed form.
        let public_key = parent_key.public_key().to_encoded_point(true);

        // Serialize child index to a 4-byte sequence.
        let index_as_bytes = index.as_be_bytes();
        // Concatenate serialized compressed point and serialized index.
        let data = [public_key.as_bytes(), &index_as_bytes].concat();
        // Sign data with the chain code from the parent extended key.
        let signing_key = hmac::Key::new(HMAC_SHA512, self.chain_code().as_ref());
        let tag = hmac::sign(&signing_key, &data);

        // Split tag's bytes into two 32-byte sequences.
        let (first_byte_seq, second_byte_seq): ([u8; 32], [u8; 32]) = {
            (
                tag.as_ref()[..32]
                    .try_into()
                    .expect("first 32-byte sequence, scalar"),
                tag.as_ref()[32..64]
                    .try_into()
                    .expect("second 32-byte sequence, chain_code"),
            )
        };

        let child_key = Self::compute_child_private_key(first_byte_seq, &parent_key)?;
        let fingerprint = {
            let public_key_bytes = PublicKeyBytes::from(parent_key_bytes);
            Fingerprint::compute(public_key_bytes.as_ref())
        };
        let chain_code = ChainCode::new(second_byte_seq);

        let mut child_key_bytes: [u8; 33] = [0_u8; 33];
        child_key_bytes[1..33].copy_from_slice(child_key.to_bytes().as_ref());

        Ok(Self::Private {
            version: *self.version(),
            depth: self.depth().increment().ok_or(Error::InvalidDepth)?,
            fingerprint,
            index,
            chain_code,
            key: PrivateKeyBytes(child_key_bytes),
        })
    }

    fn derive_hardened_child_private_key(
        &self,
        parent_key_bytes: &PrivateKeyBytes,
        index: Index,
    ) -> crate::error::Result<Self> {
        let parent_key: SecretKey<Secp256k1> = parent_key_bytes.into();

        let data = [
            0x00_u8.to_be_bytes().as_ref(),
            parent_key.to_bytes().as_slice(),
            index.as_be_bytes().as_ref(),
        ]
        .concat();
        let key = hmac::Key::new(HMAC_SHA512, self.chain_code().as_ref());
        let tag = hmac::sign(&key, &data);

        // Split tag's bytes into two 32-byte sequences.
        let (first_byte_seq, second_byte_seq): ([u8; 32], [u8; 32]) = {
            (
                tag.as_ref()[..32]
                    .try_into()
                    .expect("first 32-byte sequence, scalar"),
                tag.as_ref()[32..64]
                    .try_into()
                    .expect("second 32-byte sequence, chain_code"),
            )
        };

        // Parse first 32-byte sequence and sum it to the parent private key scalar to compute the
        // child key
        let child_key = Self::compute_child_private_key(first_byte_seq, &parent_key)?;
        let fingerprint = {
            let public_key_bytes = PublicKeyBytes::from(parent_key_bytes);
            Fingerprint::compute(public_key_bytes.as_ref())
        };
        let chain_code = ChainCode::new(second_byte_seq);

        let mut child_key_bytes: [u8; 33] = [0_u8; 33];
        child_key_bytes[1..33].copy_from_slice(child_key.to_bytes().as_ref());

        Ok(Self::Private {
            version: *self.version(),
            depth: self.depth().increment().ok_or(Error::InvalidDepth)?,
            fingerprint,
            index,
            chain_code,
            key: PrivateKeyBytes(child_key_bytes),
        })
    }

    fn derive_normal_child_public_key(
        &self,
        parent_key: &PublicKeyBytes,
        index: Index,
    ) -> crate::error::Result<Self> {
        let parent_public_key =
            k256::PublicKey::from_sec1_bytes(&self.key()[0..33]).expect("public key");

        let (first_byte_seq, second_byte_seq): ([u8; 32], [u8; 32]) = {
            let serialized_point = Self::serialize_point(parent_public_key.to_projective());
            let data = [serialized_point.as_ref(), index.as_be_bytes().as_ref()].concat();

            let signing_key = hmac::Key::new(HMAC_SHA512, self.chain_code().as_ref());
            let tag = hmac::sign(&signing_key, &data);

            (
                tag.as_ref()[0..32]
                    .try_into()
                    .expect("first 32-byte sequence, scalar"),
                tag.as_ref()[32..64]
                    .try_into()
                    .expect("second 32-byte sequence, chain code"),
            )
        };

        let child_key: [u8; 33] = {
            let integer = Self::parse_256_bit(first_byte_seq);
            let point = Self::point(integer)?;

            let child_key = point + parent_public_key.to_projective();
            if bool::from(child_key.is_identity()) {
                return Err(Error::ChildKeyDerivation(ChildKeyDerivationError::InvalidChildKey));
            }

            Self::serialize_point(child_key)[0..33]
                .try_into()
                .expect("serialize public key")
        };
        let fingerprint = Fingerprint::compute(parent_key.as_ref());
        let chain_code = ChainCode::new(second_byte_seq);

        Ok(Self::Public {
            version: *self.version(),
            depth: self.depth().increment().ok_or(Error::InvalidDepth)?,
            fingerprint,
            index,
            chain_code,
            key: PublicKeyBytes(child_key),
        })
    }

    fn compute_child_private_key(
        bytes: [u8; 32],
        parent_key: &SecretKey<Secp256k1>,
    ) -> crate::error::Result<SecretKey<Secp256k1>> {
        // Converts and validates the 32-byte sequence into a scalar.
        let scalar: Scalar = ScalarPrimitive::new(Self::parse_256_bit(bytes))
            .into_option()
            .ok_or(Error::ChildKeyDerivation(
                ChildKeyDerivationError::InvalidChildKey,
            ))?
            .into();

        // Adds the 32-byte sequence scalar and the parent key scalar (mod n)
        let parent_key_scalar = *parent_key.to_nonzero_scalar();
        let child_key_scalar = NonZeroScalar::new(scalar.add(&parent_key_scalar))
            .into_option()
            .ok_or(Error::ChildKeyDerivation(ChildKeyDerivationError::InvalidChildKey))?;

        Ok(SecretKey::from(child_key_scalar))
    }

    fn point(p: U256) -> Result<ProjectivePoint> {
        let scalar: Scalar = ScalarPrimitive::new(p)
            .into_option()
            .ok_or(Error::ChildKeyDerivation(ChildKeyDerivationError::InvalidChildKey))?
            .into();

        Ok(ProjectivePoint::mul_by_generator(&scalar))
    }

    fn serialize_256_bit(p: U256) -> [u8; 32] {
        p.to_be_bytes()
    }

    fn serialize_point(p: ProjectivePoint) -> Box<[u8]> {
        p.to_encoded_point(true).to_bytes()
    }

    fn parse_256_bit(bytes: [u8; 32]) -> U256 {
        U256::from_be_slice(&bytes)
    }

    pub fn as_base58(&self) -> String {
        let mut serialized_format: [u8; 82] = [0_u8; 82];
        serialized_format[0..4].copy_from_slice(self.version().value().as_ref());
        serialized_format[4] = *self.depth().value();
        serialized_format[5..9].copy_from_slice(self.fingerprint().as_ref());
        serialized_format[9..13].copy_from_slice(self.index().as_be_bytes().as_ref());
        serialized_format[13..45].copy_from_slice(self.chain_code().as_ref());
        serialized_format[45..78].copy_from_slice(self.key());
        // Double SHA-256 checksum of the extended key serialized format
        let checksum = Sha256::digest(Sha256::digest(&serialized_format[0..78]));
        // Copy 4-bytes of checksum
        serialized_format[78..82].copy_from_slice(&checksum[0..4]);
        serialized_format.to_base58()
    }
}

impl std::fmt::Display for ExtendedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self.as_base58())
    }
}

impl std::str::FromStr for ExtendedKey {
    type Err = Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let bytes = s.from_base58().map_err(|_| Error::ParseExtendedKey("string is not valid base58"))?;

        let data: [u8; 78] = bytes
            .get(0..78)
            .ok_or(Error::ParseExtendedKey("extended key size is invalid"))?
            .try_into()
            .unwrap();

        let checksum: [u8; 4] = bytes
            .get(78..82)
            .ok_or(Error::ParseExtendedKey("checksum not found"))?
            .try_into()
            .unwrap();

        // Validate checksum
        let true_checksum: [u8; 4] = Sha256::digest(Sha256::digest(data))
            .get(0..4)
            .unwrap()
            .try_into()
            .unwrap();

        if checksum != true_checksum {
            return Err(Error::ParseExtendedKey("checksum does not match the computed checksum"));
        }

        // Parse bytes
        let version = {
            let version: [u8; 4] = data[0..4].try_into().unwrap();
            Version::try_from(version).map_err(|_| Error::ParseExtendedKey("version is invalid"))?
        };
        let depth = Depth::from(data[4]);
        let fingerprint = {
            let fingerprint: [u8; 4] = data[5..9].try_into().unwrap();
            Fingerprint::from(fingerprint)
        };
        let index = {
            let index: [u8; 4] = data[9..13].try_into().unwrap();
            Index::from(index)
        };

        // Validate if depth, fingerprint and index are all zero or all not zero
        if (depth.is_zero() != fingerprint.is_zero()) || (fingerprint.is_zero() != index.is_zero())
        {
            return Err(Error::ParseExtendedKey("invalid depth, fingerprint or index"));
        }

        let chain_code = {
            let chain_code: [u8; 32] = data[13..45].try_into().unwrap();
            ChainCode::from(chain_code)
        };

        let key: [u8; 33] = data[45..78].try_into().unwrap();
        let tag_byte = key[0];
        match tag_byte {
            0x0 => {
                if !version.is_private_key() {
                    return Err(Error::ParseExtendedKey("version does not correspond to a private key"));
                }
                Ok(Self::Private {
                    version,
                    depth,
                    fingerprint,
                    index,
                    chain_code,
                    key: PrivateKeyBytes::try_from(key.as_slice())?,
                })
            }
            0x02 | 0x03 => {
                if !version.is_public_key() {
                    return Err(Error::ParseExtendedKey("version does not correspond to a public key"));
                }
                Ok(Self::Public {
                    version,
                    depth,
                    fingerprint,
                    index,
                    chain_code,
                    key: PublicKeyBytes::try_from(key.as_slice())?,
                })
            }
            _ => Err(Error::ParseExtendedKey("key header byte is invalid")),
        }
    }
}

impl std::fmt::Debug for ExtendedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Public {
                version,
                depth,
                fingerprint,
                index,
                chain_code,
                ..
            } => f
                .debug_struct("Public")
                .field("version", version)
                .field("depth", depth)
                .field("fingerprint", fingerprint)
                .field("index", index)
                .field("chain_code", chain_code)
                .field("key", &"redacted")
                .finish(),
            Self::Private {
                version,
                depth,
                fingerprint,
                index,
                chain_code,
                ..
            } => f
                .debug_struct("Private")
                .field("version", version)
                .field("depth", depth)
                .field("fingerprint", fingerprint)
                .field("index", index)
                .field("chain_code", chain_code)
                .field("key", &"redacted")
                .finish(),
        }
    }
}
