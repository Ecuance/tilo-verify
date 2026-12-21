// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Double signature parallèle crypto-agile (ADR 0001 ; MS § 3.3 et § 4.3).
//!
//! - Chaque signature porte `alg_id`, `key_id` (SHA-512 du SubjectPublicKeyInfo DER) et un rôle ;
//!   un enregistrement peut en porter N (table `signature` séparée, hors hash).
//! - Registre : `0x0101` ML-DSA-87 **pur**, contexte vide ; `0x0201` ECDSA P-384 / SHA-384,
//!   encodage fixe r‖s de 96 octets. Aucun autre algorithme n'est pris en charge (SHA-256, P-256,
//!   Ed25519, HashML-DSA, SLH-DSA… sont interdits par l'ADR 0001).
//! - On signe un **TBS** structuré qui contient le hash de l'enregistrement, jamais le canon brut.
//!
//! Implémentation de production : `aws-lc-rs` (fonctionnalité `aws-lc` ; API ML-DSA stabilisée,
//! aucune fonctionnalité `unstable` requise). Contre-vérification indépendante : RustCrypto
//! (`ml-dsa`, `p384`). Sans la fonctionnalité `aws-lc` (`tilo-verify` construit seul, sources
//! de l'archive), seuls les vérificateurs RustCrypto existent : aucun signataire.

#[cfg(feature = "aws-lc")]
mod aws_lc;
mod croisee;
mod rustcrypto;

#[cfg(feature = "aws-lc")]
pub use aws_lc::{
    DocumentPkcs8, SignataireEcdsaP384, SignataireMlDsa87, VerificateurEcdsaP384AwsLc,
    VerificateurMlDsa87AwsLc,
};
pub use croisee::VerificateurCroise;
pub use rustcrypto::{VerificateurEcdsaP384RustCrypto, VerificateurMlDsa87RustCrypto};

use crate::domaine::{Cadre, Domaine, ErreurCadre, Mode};
use crate::hachage::{AlgoHachage, Empreinte512, TAILLE_EMPREINTE, sha512};
use crate::numerotation::{PolitiqueId, Seq, SourceId};

/// Identifiant d'algorithme de signature du registre crypto-agile (`alg_id`).
///
/// La valeur brute est conservée pour signaler un algorithme inconnu lu dans un enregistrement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AlgId(u16);

impl AlgId {
    /// ML-DSA-87 pur (FIPS 204), contexte vide.
    pub const ML_DSA_87: AlgId = AlgId(0x0101);
    /// ECDSA P-384 / SHA-384, signature r‖s de 96 octets.
    pub const ECDSA_P384_SHA384: AlgId = AlgId(0x0201);

    /// Construit un identifiant depuis sa valeur brute.
    #[must_use]
    pub const fn depuis_code(code: u16) -> Self {
        AlgId(code)
    }

    /// Valeur brute du registre.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.0
    }

    /// Vrai si l'algorithme est pris en charge par cette version.
    #[must_use]
    pub const fn est_pris_en_charge(self) -> bool {
        matches!(self.0, 0x0101 | 0x0201)
    }

    /// Vrai si l'algorithme résiste au quantique (ADR 0001 : obligatoire, jamais un classique seul).
    #[must_use]
    pub const fn est_post_quantique(self) -> bool {
        self.0 == Self::ML_DSA_87.0
    }

    /// Nom lisible.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self.0 {
            0x0101 => "ML-DSA-87",
            0x0201 => "ECDSA-P384-SHA384",
            _ => "inconnu",
        }
    }

    /// Taille exacte d'une signature, si l'algorithme est connu.
    #[must_use]
    pub const fn taille_signature(self) -> Option<usize> {
        match self.0 {
            0x0101 => Some(4627),
            0x0201 => Some(96),
            _ => None,
        }
    }
}

impl core::fmt::Display for AlgId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "0x{:04x} ({})", self.0, self.nom())
    }
}

/// Identifiant de clé : SHA-512 du SubjectPublicKeyInfo DER (MS § 3.2).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; TAILLE_EMPREINTE]);

impl KeyId {
    /// Calcule l'identifiant d'une clé publique SPKI DER.
    #[must_use]
    pub fn depuis_spki_der(spki_der: &[u8]) -> Self {
        KeyId(*sha512(spki_der).octets())
    }

    /// Construit un identifiant depuis ses 64 octets (lecture).
    #[must_use]
    pub const fn depuis_octets(octets: [u8; TAILLE_EMPREINTE]) -> Self {
        KeyId(octets)
    }

    /// Octets de l'identifiant.
    #[must_use]
    pub const fn octets(&self) -> &[u8; TAILLE_EMPREINTE] {
        &self.0
    }

    /// Forme d'affichage : 16 premiers caractères hexadécimaux.
    #[must_use]
    pub fn court(&self) -> String {
        let hex = crate::hex::encoder(&self.0);
        hex.get(..16).map(str::to_owned).unwrap_or(hex)
    }
}

impl core::fmt::Debug for KeyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KeyId({}…)", self.court())
    }
}

impl core::fmt::Display for KeyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.court())
    }
}

/// Rôle d'une signature (MS § 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoleSignature {
    /// Signature de l'émetteur (obligatoire).
    Emetteur,
    /// Sur-signature (migration d'algorithme future, réservé).
    Sursignature,
    /// Témoin (réservé).
    Temoin,
}

impl RoleSignature {
    /// Code inscrit dans le TBS.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            RoleSignature::Emetteur => "EMETTEUR",
            RoleSignature::Sursignature => "SURSIGNATURE",
            RoleSignature::Temoin => "TEMOIN",
        }
    }
}

/// Une signature attachée à un enregistrement (ligne de la table `signature`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureEnregistrement {
    /// Algorithme.
    pub alg_id: AlgId,
    /// Clé signataire.
    pub key_id: KeyId,
    /// Rôle.
    pub role: RoleSignature,
    /// Octets de signature.
    pub valeur: Vec<u8>,
}

/// Construit le message signé (TBS, MS § 4.3) :
/// `"FR-TILO/SIG/1\0" ‖ be16(alg_id) ‖ lv16(key_id) ‖ lv16(role) ‖ be16(hash_alg) ‖ lv16(hash)
/// ‖ lv16(politique_id)`. Le TBS inclut `alg_id`, `key_id` et `role` : une signature ne peut être
/// réattribuée à une autre clé, un autre algorithme ou un autre rôle.
pub fn message_a_signer(
    mode: Mode,
    alg_id: AlgId,
    key_id: &KeyId,
    role: RoleSignature,
    hash_alg: AlgoHachage,
    hash: &Empreinte512,
    politique_id: &PolitiqueId,
) -> Result<Vec<u8>, ErreurCadre> {
    let mut cadre = Cadre::nouveau(Domaine::Signature, mode);
    cadre
        .be16(alg_id.code())
        .lv16(key_id.octets())?
        .lv16(role.code().as_bytes())?
        .be16(hash_alg.code())
        .lv16(hash.octets())?
        .lv16(politique_id.as_str().as_bytes())?;
    Ok(cadre.fin())
}

/// Erreur de création ou d'import de clé.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurCle {
    /// Clé refusée par l'implémentation.
    #[error("clé refusée ({implementation}) : {detail}")]
    Rejetee {
        /// Implémentation.
        implementation: &'static str,
        /// Détail.
        detail: String,
    },
}

/// Erreur de signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurSignature {
    /// Échec de l'opération de signature.
    #[error("échec de la signature {alg} : {detail}")]
    Echec {
        /// Algorithme.
        alg: AlgId,
        /// Détail.
        detail: String,
    },
}

/// Erreur de vérification d'une signature.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurVerification {
    /// Clé publique illisible ou d'un autre algorithme.
    #[error("clé publique invalide pour {alg} ({implementation})")]
    CleInvalide {
        /// Algorithme attendu.
        alg: AlgId,
        /// Implémentation.
        implementation: &'static str,
    },
    /// Signature de taille ou de forme incorrecte.
    #[error("signature malformée pour {alg} ({implementation})")]
    SignatureMalformee {
        /// Algorithme.
        alg: AlgId,
        /// Implémentation.
        implementation: &'static str,
    },
    /// Signature invalide.
    #[error("signature invalide ({implementation})")]
    SignatureInvalide {
        /// Implémentation.
        implementation: &'static str,
    },
    /// Les deux implémentations ne donnent pas le même verdict (anomalie critique).
    #[error("désaccord entre implémentations : {acceptee} accepte, {refusee} refuse")]
    DesaccordImplementations {
        /// Implémentation qui accepte.
        acceptee: &'static str,
        /// Implémentation qui refuse.
        refusee: &'static str,
    },
}

/// Signataire en mémoire ou adossé à un conteneur, pour un algorithme et une clé donnés.
pub trait Signataire: Send + Sync {
    /// Algorithme.
    fn alg_id(&self) -> AlgId;
    /// Identifiant de la clé (SHA-512 du SPKI DER).
    fn key_id(&self) -> KeyId;
    /// Clé publique SPKI DER.
    fn spki_der(&self) -> &[u8];
    /// Signe un TBS déjà encadré (voir [`message_a_signer`]).
    fn signer(&self, tbs: &[u8]) -> Result<Vec<u8>, ErreurSignature>;
}

/// Vérificateur d'un algorithme (une implémentation donnée).
pub trait Verificateur: Send + Sync {
    /// Algorithme vérifié.
    fn alg_id(&self) -> AlgId;
    /// Nom de l'implémentation (pour les rapports).
    fn implementation(&self) -> &'static str;
    /// Vérifie `signature` sur `message` avec la clé publique SPKI DER.
    fn verifier(
        &self,
        spki_der: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), ErreurVerification>;
}

/// Implémentations de vérification de cette construction, pour les rapports.
#[cfg(feature = "aws-lc")]
pub const IMPLEMENTATIONS_VERIFICATION: &str = "aws-lc-rs ET RustCrypto";
/// Implémentations de vérification de cette construction, pour les rapports.
#[cfg(not(feature = "aws-lc"))]
pub const IMPLEMENTATIONS_VERIFICATION: &str =
    "RustCrypto (implémentation indépendante de la production)";

/// Vérificateurs par défaut : pour chaque algorithme, `aws-lc-rs` **et** RustCrypto doivent
/// accepter la signature (vérification différentielle, MS § 12.5, décision D-STO-06). Sans la
/// fonctionnalité `aws-lc`, RustCrypto seul (implémentation indépendante de la production).
#[must_use]
pub fn verificateurs_croises() -> Vec<VerificateurCroise> {
    vec![
        VerificateurCroise::ml_dsa_87(),
        VerificateurCroise::ecdsa_p384(),
    ]
}

// --- Signataire externe (TPM / HSM) : interface seulement (INA § 10.6) -----------------------

/// Dernière position signée par un signataire de chaîne (anti-retour).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EtatSignataire {
    /// Dernier `seq` signé, s'il existe.
    pub dernier_seq: Option<Seq>,
    /// Hash du dernier enregistrement signé.
    pub dernier_hash: Option<Empreinte512>,
}

/// Message à faire signer par un algorithme et une clé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageASigner {
    /// Algorithme.
    pub alg_id: AlgId,
    /// Clé attendue.
    pub key_id: KeyId,
    /// TBS encadré.
    pub tbs: Vec<u8>,
}

/// Demande de signature adressée à un signataire de chaîne externe.
#[derive(Clone, Debug)]
pub struct DemandeSignature<'a> {
    /// Source concernée.
    pub source_id: &'a SourceId,
    /// Position à signer.
    pub seq: Seq,
    /// Hash précédent (contrôle de continuité par le signataire).
    pub prev_hash: &'a Empreinte512,
    /// Hash de l'enregistrement.
    pub hash: &'a Empreinte512,
    /// Un TBS par algorithme exigé.
    pub messages: &'a [MessageASigner],
    /// Canon du JET `SIGNATURE_ORPHELINE` si la position a déjà été signée (INA § 5.12).
    pub divulgation: Option<&'a [u8]>,
}

/// Refus d'un signataire de chaîne externe.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RefusSignataire {
    /// `seq` non croissant.
    #[error("seq {demande} inférieur ou égal au dernier signé {dernier}")]
    SeqNonCroissant {
        /// Seq demandé.
        demande: u64,
        /// Dernier seq signé.
        dernier: u64,
    },
    /// `prev_hash` différent du dernier hash signé.
    #[error("prev_hash différent du dernier signé")]
    PrevHashInattendu,
    /// Position déjà signée sans divulgation de l'orphelin.
    #[error("position {seq} déjà signée : divulgation SIGNATURE_ORPHELINE exigée")]
    OrphelinNonDivulgue {
        /// Position.
        seq: u64,
    },
    /// Conteneur de clé indisponible.
    #[error("conteneur de clé indisponible : {0}")]
    Conteneur(String),
}

/// Signataire de chaîne **externe** (TPM, HSM, processus `caisse-signer`) : refuse tout `seq` non
/// croissant et exige la divulgation des signatures orphelines (ADR 0002, INA § 10.6).
/// Interface seulement : aucune implémentation dans cette crate sans I/O.
pub trait SignataireChaine: Send + Sync {
    /// Dernière position signée.
    fn etat(&self) -> Result<EtatSignataire, RefusSignataire>;
    /// Signe tous les messages de la demande, ou refuse.
    fn signer(
        &self,
        demande: &DemandeSignature<'_>,
    ) -> Result<Vec<SignatureEnregistrement>, RefusSignataire>;
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    #[test]
    fn tbs_fige() {
        let tbs = message_a_signer(
            Mode::Reel,
            AlgId::ML_DSA_87,
            &KeyId::depuis_octets([0x11; 64]),
            RoleSignature::Emetteur,
            AlgoHachage::SHA512,
            &Empreinte512::depuis_octets([0x22; 64]),
            &PolitiqueId::nouveau("POL-FR-2027-1").unwrap(),
        )
        .unwrap();
        insta::assert_snapshot!("tbs_mldsa87_reel_hex", hex::encode(&tbs));
        let tbs_formation = message_a_signer(
            Mode::Formation,
            AlgId::ML_DSA_87,
            &KeyId::depuis_octets([0x11; 64]),
            RoleSignature::Emetteur,
            AlgoHachage::SHA512,
            &Empreinte512::depuis_octets([0x22; 64]),
            &PolitiqueId::nouveau("POL-FR-2027-1").unwrap(),
        )
        .unwrap();
        assert_ne!(tbs, tbs_formation);
    }

    #[test]
    fn registre() {
        assert!(AlgId::ML_DSA_87.est_post_quantique());
        assert!(!AlgId::ECDSA_P384_SHA384.est_post_quantique());
        assert!(!AlgId::depuis_code(0x0301).est_pris_en_charge());
        assert_eq!(AlgId::ML_DSA_87.to_string(), "0x0101 (ML-DSA-87)");
    }
}
