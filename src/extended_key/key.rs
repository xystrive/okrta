use elliptic_curve::group::prime::PrimeCurveAffine;
use elliptic_curve::point::DecompressPoint;
use elliptic_curve::sec1::Tag;
use elliptic_curve::{AffinePoint, FieldBytes, PublicKey, Scalar, ScalarPrimitive, SecretKey};

use k256::Secp256k1;

use crate::error::Error;


impl AsRef<[u8]> for PrivateKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let value: [u8; 33] = value.try_into().map_err(|_| Error::InvalidExtendedKey)?;

        let tag_byte = value[0];
        let data = &value[1..33];

        match tag_byte == 0x0 {
            true => {
                let scalar: Scalar<Secp256k1> = ScalarPrimitive::from_slice(&data)
                    .map_err(|_| Error::InvalidExtendedKey)?
                    .into();

                if scalar.is_zero().into() {
                    return Err(Error::InvalidExtendedKey);
                }

                Ok(Self(value))
            }
            false => Err(Error::InvalidExtendedKey),
        }
    }
}

pub struct PublicKey([u8; 33]);

impl From<[u8; 33]> for PublicKey {
    fn from(value: [u8; 33]) -> Self {
        Self(value)
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = Error;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let value: [u8; 33] = value.try_into().map_err(|_| Error::InvalidExtendedKey)?;

        let tag_byte = value[0];
        let data = &value[1..33];

        match tag_byte == 0x02 || tag_byte == 0x03 {
            true => {
                let scalar_bytes = FieldBytes::<Secp256k1>::from_slice(data);
                let is_y_odd = u8::from(tag_byte == Tag::CompressedOddY as u8);
                let affine_point =
                    AffinePoint::<Secp256k1>::decompress(scalar_bytes, is_y_odd.into())
                        .into_option()
                        .ok_or(Error::InvalidExtendedKey)?;

                if affine_point.is_identity().into() {
                    return Err(Error::InvalidExtendedKey);
                }

                Ok(Self(value))
            }
            false => Err(Error::InvalidExtendedKey),
        }
    }
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
