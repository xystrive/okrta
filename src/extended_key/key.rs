use elliptic_curve::group::prime::PrimeCurveAffine;
use elliptic_curve::point::DecompressPoint;
use elliptic_curve::sec1::Tag;
use elliptic_curve::{AffinePoint, FieldBytes, PublicKey, Scalar, ScalarPrimitive, SecretKey};

use k256::Secp256k1;

use crate::error::Error;

pub struct PrivateKeyBytes(pub(crate) [u8; 33]);

impl AsRef<[u8]> for PrivateKeyBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for PrivateKeyBytes {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let value: [u8; 33] = value
            .try_into()
            .map_err(|_| Error::InvalidKey("invalid private key size"))?;

        let tag_byte = value[0];
        let data = &value[1..33];

        match tag_byte == 0x0 {
            true => {
                let scalar: Scalar<Secp256k1> = ScalarPrimitive::from_slice(&data)
                    .map_err(|_| Error::InvalidKey("invalid private key scalar"))?
                    .into();

                if scalar.is_zero().into() {
                    return Err(Error::InvalidKey("invalid private key scalar"));
                }

                Ok(Self(value))
            }
            false => Err(Error::InvalidKey("invalid compressed private key tag byte")),
        }
    }
}

impl From<&PrivateKeyBytes> for SecretKey<Secp256k1> {
    fn from(value: &PrivateKeyBytes) -> Self {
        SecretKey::from_slice(&value.0[1..33]).unwrap()
    }
}

pub struct PublicKeyBytes(pub(super) [u8; 33]);

impl TryFrom<&[u8]> for PublicKeyBytes {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let value: [u8; 33] = value
            .try_into()
            .map_err(|_| Error::InvalidKey("invalid public key size"))?;

        let tag_byte = value[0];
        let data = &value[1..33];

        match tag_byte == 0x02 || tag_byte == 0x03 {
            true => {
                let scalar_bytes = FieldBytes::<Secp256k1>::from_slice(data);
                let is_y_odd = u8::from(tag_byte == Tag::CompressedOddY as u8);
                let affine_point =
                    AffinePoint::<Secp256k1>::decompress(scalar_bytes, is_y_odd.into())
                        .into_option()
                        .ok_or(Error::InvalidKey("invalid public key"))?;

                if affine_point.is_identity().into() {
                    return Err(Error::InvalidKey("public key is the identity point"));
                }

                Ok(Self(value))
            }
            false => Err(Error::InvalidKey("invalid compressed public key tag byte")),
        }
    }
}

impl AsRef<[u8]> for PublicKeyBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<&PublicKeyBytes> for PublicKey<Secp256k1> {
    fn from(value: &PublicKeyBytes) -> Self {
        PublicKey::from_sec1_bytes(&value.0).unwrap()
    }
}

impl From<&PrivateKeyBytes> for PublicKeyBytes {
    fn from(value: &PrivateKeyBytes) -> Self {
        Into::<SecretKey<Secp256k1>>::into(value)
            .public_key()
            .to_sec1_bytes()
            .as_ref()
            .try_into()
            .unwrap()
    }
}
