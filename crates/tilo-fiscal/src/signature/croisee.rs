// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vérification différentielle : deux implémentations indépendantes doivent donner le même
//! verdict (MS § 12.5 : `aws-lc-rs` + RustCrypto à l'ingestion). Sans la fonctionnalité `aws-lc`
//! (`tilo-verify` construit seul, sources de l'archive), RustCrypto vérifie seul : c'est alors
//! l'implémentation indépendante de celle qui a produit les preuves (archivage.md § 14).

use super::{
    AlgId, ErreurVerification, Verificateur, VerificateurEcdsaP384RustCrypto,
    VerificateurMlDsa87RustCrypto,
};
#[cfg(feature = "aws-lc")]
use super::{VerificateurEcdsaP384AwsLc, VerificateurMlDsa87AwsLc};

/// Vérificateur qui exige l'accord de deux implémentations d'un même algorithme (ou d'une seule,
/// RustCrypto, sans la fonctionnalité `aws-lc`).
pub struct VerificateurCroise {
    alg_id: AlgId,
    premiere: Box<dyn Verificateur>,
    seconde: Option<Box<dyn Verificateur>>,
}

impl core::fmt::Debug for VerificateurCroise {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerificateurCroise")
            .field("alg_id", &self.alg_id)
            .field("premiere", &self.premiere.implementation())
            .field(
                "seconde",
                &self.seconde.as_ref().map(|s| s.implementation()),
            )
            .finish()
    }
}

impl VerificateurCroise {
    /// Combine deux vérificateurs ; `None` s'ils ne vérifient pas le même algorithme.
    #[must_use]
    pub fn nouveau(
        premiere: Box<dyn Verificateur>,
        seconde: Box<dyn Verificateur>,
    ) -> Option<Self> {
        let alg_id = premiere.alg_id();
        (seconde.alg_id() == alg_id).then_some(VerificateurCroise {
            alg_id,
            premiere,
            seconde: Some(seconde),
        })
    }

    /// ML-DSA-87 : `aws-lc-rs` + RustCrypto (RustCrypto seul sans la fonctionnalité `aws-lc`).
    #[must_use]
    pub fn ml_dsa_87() -> Self {
        #[cfg(feature = "aws-lc")]
        let (premiere, seconde): (Box<dyn Verificateur>, Option<Box<dyn Verificateur>>) = (
            Box::new(VerificateurMlDsa87AwsLc),
            Some(Box::new(VerificateurMlDsa87RustCrypto)),
        );
        #[cfg(not(feature = "aws-lc"))]
        let (premiere, seconde): (Box<dyn Verificateur>, Option<Box<dyn Verificateur>>) =
            (Box::new(VerificateurMlDsa87RustCrypto), None);
        VerificateurCroise {
            alg_id: AlgId::ML_DSA_87,
            premiere,
            seconde,
        }
    }

    /// ECDSA P-384 : `aws-lc-rs` + RustCrypto (RustCrypto seul sans la fonctionnalité `aws-lc`).
    #[must_use]
    pub fn ecdsa_p384() -> Self {
        #[cfg(feature = "aws-lc")]
        let (premiere, seconde): (Box<dyn Verificateur>, Option<Box<dyn Verificateur>>) = (
            Box::new(VerificateurEcdsaP384AwsLc),
            Some(Box::new(VerificateurEcdsaP384RustCrypto)),
        );
        #[cfg(not(feature = "aws-lc"))]
        let (premiere, seconde): (Box<dyn Verificateur>, Option<Box<dyn Verificateur>>) =
            (Box::new(VerificateurEcdsaP384RustCrypto), None);
        VerificateurCroise {
            alg_id: AlgId::ECDSA_P384_SHA384,
            premiere,
            seconde,
        }
    }
}

impl Verificateur for VerificateurCroise {
    fn alg_id(&self) -> AlgId {
        self.alg_id
    }

    fn implementation(&self) -> &'static str {
        if self.seconde.is_some() {
            "croisée (aws-lc-rs + RustCrypto)"
        } else {
            "RustCrypto (implémentation indépendante)"
        }
    }

    fn verifier(
        &self,
        spki_der: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ErreurVerification> {
        let a = self.premiere.verifier(spki_der, message, signature);
        let Some(seconde) = &self.seconde else {
            return a;
        };
        let b = seconde.verifier(spki_der, message, signature);
        match (a, b) {
            (Ok(()), Ok(())) => Ok(()),
            (Ok(()), Err(_)) => Err(ErreurVerification::DesaccordImplementations {
                acceptee: self.premiere.implementation(),
                refusee: seconde.implementation(),
            }),
            (Err(_), Ok(())) => Err(ErreurVerification::DesaccordImplementations {
                acceptee: seconde.implementation(),
                refusee: self.premiere.implementation(),
            }),
            (Err(e), Err(_)) => Err(e),
        }
    }
}
