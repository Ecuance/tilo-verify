// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Contre-vérification indépendante avec RustCrypto (`ml-dsa`, `p384`), MS § 12.5 et § 13.2.
//!
//! Avertissement : `ml-dsa` n'a jamais été audité ; il sert de seconde implémentation pour
//! détecter un défaut de l'une ou de l'autre, jamais de vérificateur unique.

use ml_dsa::pkcs8::DecodePublicKey as _;
use ml_dsa::{MlDsa87, Signature as SignatureMlDsa, VerifyingKey as CleMlDsa};
use p384::ecdsa::signature::Verifier as _;
use p384::ecdsa::{Signature as SignatureP384, VerifyingKey as CleP384};

use super::{AlgId, ErreurVerification, Verificateur};

const IMPLEMENTATION: &str = "RustCrypto";

/// Vérificateur ML-DSA-87 pur, contexte vide (`ml-dsa`).
#[derive(Clone, Copy, Debug, Default)]
pub struct VerificateurMlDsa87RustCrypto;

impl Verificateur for VerificateurMlDsa87RustCrypto {
    fn alg_id(&self) -> AlgId {
        AlgId::ML_DSA_87
    }

    fn implementation(&self) -> &'static str {
        IMPLEMENTATION
    }

    fn verifier(
        &self,
        spki_der: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ErreurVerification> {
        let cle = CleMlDsa::<MlDsa87>::from_public_key_der(spki_der).map_err(|_| {
            ErreurVerification::CleInvalide {
                alg: AlgId::ML_DSA_87,
                implementation: IMPLEMENTATION,
            }
        })?;
        let signature = SignatureMlDsa::<MlDsa87>::try_from(signature).map_err(|_| {
            ErreurVerification::SignatureMalformee {
                alg: AlgId::ML_DSA_87,
                implementation: IMPLEMENTATION,
            }
        })?;
        if cle.verify_with_context(message, &[], &signature) {
            Ok(())
        } else {
            Err(ErreurVerification::SignatureInvalide {
                implementation: IMPLEMENTATION,
            })
        }
    }
}

/// Vérificateur ECDSA P-384 / SHA-384, signature r‖s de 96 octets (`p384`).
#[derive(Clone, Copy, Debug, Default)]
pub struct VerificateurEcdsaP384RustCrypto;

impl Verificateur for VerificateurEcdsaP384RustCrypto {
    fn alg_id(&self) -> AlgId {
        AlgId::ECDSA_P384_SHA384
    }

    fn implementation(&self) -> &'static str {
        IMPLEMENTATION
    }

    fn verifier(
        &self,
        spki_der: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ErreurVerification> {
        let cle = CleP384::from_public_key_der(spki_der).map_err(|_| {
            ErreurVerification::CleInvalide {
                alg: AlgId::ECDSA_P384_SHA384,
                implementation: IMPLEMENTATION,
            }
        })?;
        let signature = SignatureP384::from_slice(signature).map_err(|_| {
            ErreurVerification::SignatureMalformee {
                alg: AlgId::ECDSA_P384_SHA384,
                implementation: IMPLEMENTATION,
            }
        })?;
        cle.verify(message, &signature)
            .map_err(|_| ErreurVerification::SignatureInvalide {
                implementation: IMPLEMENTATION,
            })
    }
}
