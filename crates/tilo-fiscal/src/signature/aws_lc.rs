// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Implémentation de production avec `aws-lc-rs` (ADR 0001, décision D-STO-06).
//!
//! L'API ML-DSA est stable dans `aws_lc_rs::signature` depuis 1.18 : la fonctionnalité `unstable`
//! n'est **pas** activée. `PqdsaKeyPair::sign` signe en ML-DSA **pur** avec un contexte vide, en
//! mode « hedged » (aléatoire), mode par défaut de FIPS 204. Compilation Windows MSVC sans CMake
//! ni NASM grâce à la fonctionnalité `prebuilt-nasm` d'`aws-lc-sys`.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_87,
    ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

use super::{
    AlgId, ErreurCle, ErreurSignature, ErreurVerification, KeyId, Signataire, Verificateur,
};

const IMPLEMENTATION: &str = "aws-lc-rs";

/// Clé privée sérialisée en PKCS#8 v1 DER (RFC 5208 ; ML-DSA-87 : forme « graine » de
/// RFC 9881). Contenu **secret** : jamais affiché (`Debug` masqué), effacé à la libération,
/// à écrire seulement hors du dépôt avec des droits restreints (TECH-STO-03 : clé hors de
/// portée de l'utilisateur ; ADR 0001).
pub struct DocumentPkcs8(Vec<u8>);

impl DocumentPkcs8 {
    /// Octets DER à écrire dans le fichier de clé.
    #[must_use]
    pub fn octets(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for DocumentPkcs8 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DocumentPkcs8({} octets masqués)", self.0.len())
    }
}

impl Drop for DocumentPkcs8 {
    fn drop(&mut self) {
        // Effacement au mieux (sans `unsafe`) : `black_box` empêche l'optimiseur de supprimer
        // l'écriture.
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

fn rejet(detail: impl core::fmt::Display) -> ErreurCle {
    ErreurCle::Rejetee {
        implementation: IMPLEMENTATION,
        detail: detail.to_string(),
    }
}

/// Signataire ML-DSA-87 en mémoire (clés de test, ou poste en attendant un conteneur matériel).
pub struct SignataireMlDsa87 {
    paire: PqdsaKeyPair,
    spki_der: Vec<u8>,
    key_id: KeyId,
}

impl core::fmt::Debug for SignataireMlDsa87 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignataireMlDsa87")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl SignataireMlDsa87 {
    fn depuis_paire(paire: PqdsaKeyPair) -> Result<Self, ErreurCle> {
        let spki_der = paire
            .public_key()
            .as_der()
            .map_err(rejet)?
            .as_ref()
            .to_vec();
        let key_id = KeyId::depuis_spki_der(&spki_der);
        Ok(SignataireMlDsa87 {
            paire,
            spki_der,
            key_id,
        })
    }

    /// Génère une nouvelle paire (aléa du système d'exploitation, via AWS-LC).
    pub fn generer() -> Result<Self, ErreurCle> {
        Self::depuis_paire(PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(rejet)?)
    }

    /// Dérive la paire d'une graine FIPS 204 de 32 octets (déterministe).
    pub fn depuis_graine(graine: &[u8; 32]) -> Result<Self, ErreurCle> {
        Self::depuis_paire(PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, graine).map_err(rejet)?)
    }

    /// Importe une clé privée PKCS#8.
    pub fn depuis_pkcs8(der: &[u8]) -> Result<Self, ErreurCle> {
        Self::depuis_paire(PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, der).map_err(rejet)?)
    }

    /// Exporte la clé privée en PKCS#8 v1 DER (graine FIPS 204, RFC 9881), relisible par
    /// [`Self::depuis_pkcs8`] : clés du serveur conservées dans des fichiers hors du dépôt.
    pub fn vers_pkcs8(&self) -> Result<DocumentPkcs8, ErreurCle> {
        Ok(DocumentPkcs8(
            self.paire.to_pkcs8v1().map_err(rejet)?.as_ref().to_vec(),
        ))
    }
}

impl Signataire for SignataireMlDsa87 {
    fn alg_id(&self) -> AlgId {
        AlgId::ML_DSA_87
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    fn signer(&self, tbs: &[u8]) -> Result<Vec<u8>, ErreurSignature> {
        let mut signature = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let longueur =
            self.paire
                .sign(tbs, &mut signature)
                .map_err(|e| ErreurSignature::Echec {
                    alg: AlgId::ML_DSA_87,
                    detail: e.to_string(),
                })?;
        signature.truncate(longueur);
        Ok(signature)
    }
}

/// Signataire ECDSA P-384 / SHA-384 en mémoire, signature fixe r‖s de 96 octets.
pub struct SignataireEcdsaP384 {
    paire: EcdsaKeyPair,
    spki_der: Vec<u8>,
    key_id: KeyId,
    alea: SystemRandom,
}

impl core::fmt::Debug for SignataireEcdsaP384 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignataireEcdsaP384")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl SignataireEcdsaP384 {
    fn depuis_paire(paire: EcdsaKeyPair) -> Result<Self, ErreurCle> {
        let spki_der = paire
            .public_key()
            .as_der()
            .map_err(rejet)?
            .as_ref()
            .to_vec();
        let key_id = KeyId::depuis_spki_der(&spki_der);
        Ok(SignataireEcdsaP384 {
            paire,
            spki_der,
            key_id,
            alea: SystemRandom::new(),
        })
    }

    /// Génère une nouvelle paire.
    pub fn generer() -> Result<Self, ErreurCle> {
        Self::depuis_paire(EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).map_err(rejet)?)
    }

    /// Importe une clé privée PKCS#8.
    pub fn depuis_pkcs8(der: &[u8]) -> Result<Self, ErreurCle> {
        Self::depuis_paire(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der).map_err(rejet)?,
        )
    }

    /// Exporte la clé privée en PKCS#8 v1 DER (RFC 5208, courbe P-384), relisible par
    /// [`Self::depuis_pkcs8`].
    pub fn vers_pkcs8(&self) -> Result<DocumentPkcs8, ErreurCle> {
        Ok(DocumentPkcs8(
            self.paire.to_pkcs8v1().map_err(rejet)?.as_ref().to_vec(),
        ))
    }
}

impl Signataire for SignataireEcdsaP384 {
    fn alg_id(&self) -> AlgId {
        AlgId::ECDSA_P384_SHA384
    }

    fn key_id(&self) -> KeyId {
        self.key_id
    }

    fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    fn signer(&self, tbs: &[u8]) -> Result<Vec<u8>, ErreurSignature> {
        self.paire
            .sign(&self.alea, tbs)
            .map(|s| s.as_ref().to_vec())
            .map_err(|e| ErreurSignature::Echec {
                alg: AlgId::ECDSA_P384_SHA384,
                detail: e.to_string(),
            })
    }
}

fn verifier_taille(alg: AlgId, signature: &[u8]) -> Result<(), ErreurVerification> {
    if alg.taille_signature() == Some(signature.len()) {
        Ok(())
    } else {
        Err(ErreurVerification::SignatureMalformee {
            alg,
            implementation: IMPLEMENTATION,
        })
    }
}

/// Vérificateur ML-DSA-87 (`aws-lc-rs`).
#[derive(Clone, Copy, Debug, Default)]
pub struct VerificateurMlDsa87AwsLc;

impl Verificateur for VerificateurMlDsa87AwsLc {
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
        verifier_taille(AlgId::ML_DSA_87, signature)?;
        UnparsedPublicKey::new(&ML_DSA_87, spki_der)
            .verify(message, signature)
            .map_err(|_| ErreurVerification::SignatureInvalide {
                implementation: IMPLEMENTATION,
            })
    }
}

/// Vérificateur ECDSA P-384 / SHA-384 r‖s (`aws-lc-rs`).
#[derive(Clone, Copy, Debug, Default)]
pub struct VerificateurEcdsaP384AwsLc;

impl Verificateur for VerificateurEcdsaP384AwsLc {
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
        verifier_taille(AlgId::ECDSA_P384_SHA384, signature)?;
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, spki_der)
            .verify(message, signature)
            .map_err(|_| ErreurVerification::SignatureInvalide {
                implementation: IMPLEMENTATION,
            })
    }
}
