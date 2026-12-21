// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Preuves de conservation **RFC 4998** (Evidence Record Syntax, archivage.md § 10) : structures
//! ASN.1 encodées en **DER** (`EvidenceRecord`, `ArchiveTimeStampSequence`,
//! `ArchiveTimeStampChain`, `ArchiveTimeStamp`, `PartialHashtree` ; module ASN.1 de la RFC en
//! étiquetage IMPLICITE) et **vérification** d'une preuve contre le SHA-512 d'une archive.
//!
//! Une preuve accompagne l'archive en fichier compagnon `<nom>.zip.ers.<n>` (`n` ≥ 1, chaque
//! renouvellement est un **nouveau** fichier, l'ancien n'est jamais modifié). Contrôles :
//!
//! 1. DER strict (réencodage identique), `version` = 1, `digestAlgorithms` = SHA-512 seul
//!    (ADR 0001), ni `cryptoInfos` ni `encryptionInfo` (archive non chiffrée) ;
//! 2. premier `ArchiveTimeStamp` : l'objet est le SHA-512 du ZIP ; chacun des suivants
//!    (**renouvellement d'horodatage**, RFC 4998 § 5.2) porte sur le SHA-512 du DER du champ
//!    `timeStamp` de l'horodatage précédent ;
//! 3. chemin réduit (`reducedHashtree`, § 4.3) : l'objet figure dans la première liste ; chaque
//!    liste, triée en ordre binaire croissant et concaténée, donne par SHA-512 la valeur qui
//!    rejoint la liste suivante ; la racine est l'empreinte horodatée ;
//! 4. chaque jeton RFC 3161 est vérifié ([`crate::horodatage::verifier_jeton`]) ; les dates sont
//!    croissantes et chaque renouvellement est antérieur à l'expiration du certificat de la TSA
//!    de l'horodatage qu'il couvre (§ 5.3, étape 2).
//!
//! Écart documenté : le **renouvellement d'arbre** (nouvelle chaîne après affaiblissement de
//! SHA-512, § 5.3 étape 3) n'est pas pris en charge (code 4) ; il exigerait un nouvel ADR.

use der::asn1::{OctetString, SetOfVec};
use der::oid::ObjectIdentifier;
use der::{Any, Decode, Encode, Sequence, Tagged};
use tilo_fiscal::hachage::{Empreinte512, sha512};
use x509_cert::attr::Attribute;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::horodatage::{JetonVerifie, OID_SHA512, verifier_jeton};

/// Version de la syntaxe (`v1(1)`).
pub const VERSION_ERS: u8 = 1;
/// Suffixe des fichiers de preuve : `<nom>.zip.ers.<n>`.
pub const SUFFIXE: &str = ".ers.";

/// `PartialHashtree ::= SEQUENCE OF OCTET STRING`.
pub type PartialHashtree = Vec<OctetString>;

/// `ArchiveTimeStamp` (RFC 4998 § 4.1).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ArchiveTimeStamp {
    /// `digestAlgorithm [0] AlgorithmIdentifier OPTIONAL` (absent : algorithme du jeton).
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub digest_algorithm: Option<AlgorithmIdentifierOwned>,
    /// `attributes [1] Attributes OPTIONAL` (non interprétés).
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub attributes: Option<SetOfVec<Attribute>>,
    /// `reducedHashtree [2] SEQUENCE OF PartialHashtree OPTIONAL`.
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub reduced_hashtree: Option<Vec<PartialHashtree>>,
    /// `timeStamp ContentInfo` : jeton RFC 3161 (`TimeStampToken`), conservé octet pour octet.
    pub time_stamp: Any,
}

/// `ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp`.
pub type ArchiveTimeStampChain = Vec<ArchiveTimeStamp>;
/// `ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain`.
pub type ArchiveTimeStampSequence = Vec<ArchiveTimeStampChain>;

/// `EncryptionInfo` (RFC 4998 § 3.1), refusé par cette version.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EncryptionInfo {
    /// Type.
    pub encryption_info_type: ObjectIdentifier,
    /// Valeur.
    pub encryption_info_value: Any,
}

/// `EvidenceRecord` (RFC 4998 § 3.1).
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EvidenceRecord {
    /// `version INTEGER { v1(1) }`.
    pub version: u8,
    /// `digestAlgorithms SEQUENCE OF AlgorithmIdentifier`.
    pub digest_algorithms: Vec<AlgorithmIdentifierOwned>,
    /// `cryptoInfos [0] CryptoInfos OPTIONAL`.
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub crypto_infos: Option<Vec<Attribute>>,
    /// `encryptionInfo [1] EncryptionInfo OPTIONAL`.
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub encryption_info: Option<EncryptionInfo>,
    /// `archiveTimeStampSequence ArchiveTimeStampSequence`.
    pub archive_time_stamp_sequence: ArchiveTimeStampSequence,
}

/// Erreur de lecture ou de vérification d'une preuve.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurErs {
    /// DER illisible ou non canonique.
    #[error("preuve RFC 4998 illisible : {0}")]
    Illisible(String),
    /// Variante non prise en charge (code 4) : autre algorithme, chiffrement, renouvellement
    /// d'arbre.
    #[error("preuve RFC 4998 non prise en charge : {0}")]
    NonPriseEnCharge(String),
    /// Preuve incohérente ou falsifiée (code 1).
    #[error("preuve RFC 4998 invalide : {0}")]
    Invalide(String),
}

fn invalide(detail: impl Into<String>) -> ErreurErs {
    ErreurErs::Invalide(detail.into())
}

/// Identifiant d'algorithme SHA-512 (paramètres absents).
#[must_use]
pub fn algorithme_sha512() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: OID_SHA512,
        parameters: None,
    }
}

fn est_sha512(a: &AlgorithmIdentifierOwned) -> bool {
    // Paramètres absents ou NULL (les deux formes existent pour les condensats).
    a.oid == OID_SHA512
        && a.parameters
            .as_ref()
            .is_none_or(|p| p.tag() == der::Tag::Null && p.value().is_empty())
}

/// Nœud de l'arbre de hachage : SHA-512 de la concaténation des valeurs **triées en ordre
/// binaire croissant** (RFC 4998 § 4.2, étapes 3 et 4). Un groupe d'une seule valeur donne son
/// SHA-512.
#[must_use]
pub fn noeud(valeurs: &[Empreinte512]) -> Empreinte512 {
    let mut tri: Vec<&Empreinte512> = valeurs.iter().collect();
    tri.sort_by(|a, b| a.octets().cmp(b.octets()));
    let mut concat = Vec::with_capacity(tri.len().saturating_mul(64));
    for e in tri {
        concat.extend_from_slice(e.octets());
    }
    sha512(&concat)
}

/// Racine recalculée d'un chemin réduit (RFC 4998 § 4.3) : `objet` doit figurer dans la première
/// liste ; la valeur de chaque liste rejoint la suivante (ajoutée si elle n'y figure pas déjà).
/// `None` si l'objet est absent de la première liste ou si le chemin est vide.
#[must_use]
pub fn racine_chemin(objet: &Empreinte512, listes: &[Vec<Empreinte512>]) -> Option<Empreinte512> {
    let (premiere, suite) = listes.split_first()?;
    if !premiere.contains(objet) {
        return None;
    }
    let mut h = noeud(premiere);
    for liste in suite {
        let mut groupe = liste.clone();
        if !groupe.contains(&h) {
            groupe.push(h);
        }
        h = noeud(&groupe);
    }
    Some(h)
}

/// Listes d'empreintes d'un `reducedHashtree` (chaque valeur : 64 octets, SHA-512).
pub fn listes(arbre: &[PartialHashtree]) -> Result<Vec<Vec<Empreinte512>>, ErreurErs> {
    arbre
        .iter()
        .map(|l| {
            l.iter()
                .map(|o| {
                    Empreinte512::depuis_tranche(o.as_bytes())
                        .map_err(|_| invalide("valeur du chemin réduit autre qu'un SHA-512"))
                })
                .collect()
        })
        .collect()
}

/// Lit une preuve DER (encodage canonique exigé : réencodage identique).
pub fn lire(der: &[u8]) -> Result<EvidenceRecord, ErreurErs> {
    let ers = EvidenceRecord::from_der(der).map_err(|e| ErreurErs::Illisible(e.to_string()))?;
    if ers.to_der().ok().as_deref() != Some(der) {
        return Err(ErreurErs::Illisible(
            "encodage différent du DER canonique".to_owned(),
        ));
    }
    Ok(ers)
}

/// Encode une preuve en DER.
pub fn encoder(ers: &EvidenceRecord) -> Result<Vec<u8>, ErreurErs> {
    ers.to_der()
        .map_err(|e| ErreurErs::Illisible(e.to_string()))
}

/// Empreinte couverte par un renouvellement d'horodatage : SHA-512 du DER du champ `timeStamp`
/// (RFC 4998 § 5.2).
pub fn empreinte_renouvellement(ats: &ArchiveTimeStamp) -> Result<Empreinte512, ErreurErs> {
    ats.time_stamp
        .to_der()
        .map(|d| sha512(&d))
        .map_err(|e| ErreurErs::Illisible(e.to_string()))
}

/// Un horodatage de la chaîne, vérifié.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HorodatageVerifie {
    /// Rang dans la chaîne (0 : horodatage initial).
    pub rang: usize,
    /// Empreinte couverte (ZIP ou horodatage précédent).
    pub objet: Empreinte512,
    /// Racine horodatée (= objet sans chemin réduit).
    pub racine: Empreinte512,
    /// Jeton vérifié (date, TSA, signature).
    pub jeton: JetonVerifie,
}

/// Contrôle la structure d'une preuve lue (algorithmes, chiffrement, une seule chaîne non vide).
pub fn controler_structure(ers: &EvidenceRecord) -> Result<&ArchiveTimeStampChain, ErreurErs> {
    if ers.version != VERSION_ERS {
        return Err(ErreurErs::NonPriseEnCharge(format!(
            "version {} (attendu 1)",
            ers.version
        )));
    }
    if ers.digest_algorithms.len() != 1 || !ers.digest_algorithms.iter().all(est_sha512) {
        return Err(ErreurErs::NonPriseEnCharge(
            "digestAlgorithms autre que SHA-512 seul (ADR 0001)".to_owned(),
        ));
    }
    if ers.crypto_infos.is_some() || ers.encryption_info.is_some() {
        return Err(ErreurErs::NonPriseEnCharge(
            "cryptoInfos ou encryptionInfo présents (archive chiffrée)".to_owned(),
        ));
    }
    match ers.archive_time_stamp_sequence.as_slice() {
        [chaine] if !chaine.is_empty() => Ok(chaine),
        [] | [_] => Err(invalide("aucun horodatage")),
        _ => Err(ErreurErs::NonPriseEnCharge(
            "renouvellement d'arbre (plusieurs ArchiveTimeStampChain)".to_owned(),
        )),
    }
}

/// Vérifie la preuve DER `der` d'un objet d'empreinte `objet` (SHA-512 du ZIP) : structure,
/// chemins réduits, jetons et chronologie (RFC 4998 § 4.3, § 5.3). Rend les horodatages
/// vérifiés, du plus ancien au plus récent ; l'origine des jetons (certificats de TSA reconnus)
/// est appréciée par l'appelant.
pub fn verifier(der: &[u8], objet: &Empreinte512) -> Result<Vec<HorodatageVerifie>, ErreurErs> {
    let ers = lire(der)?;
    let chaine = controler_structure(&ers)?;
    let mut verifies: Vec<HorodatageVerifie> = Vec::with_capacity(chaine.len());
    let mut couvert = *objet;
    for (rang, ats) in chaine.iter().enumerate() {
        if ats
            .digest_algorithm
            .as_ref()
            .is_some_and(|a| !est_sha512(a))
        {
            return Err(ErreurErs::NonPriseEnCharge(format!(
                "horodatage {rang} : digestAlgorithm autre que SHA-512"
            )));
        }
        let racine = match &ats.reduced_hashtree {
            None => couvert,
            Some(arbre) => racine_chemin(&couvert, &listes(arbre)?).ok_or_else(|| {
                invalide(format!(
                    "horodatage {rang} : empreinte couverte absente de la première liste du chemin réduit"
                ))
            })?,
        };
        let jeton_der = ats
            .time_stamp
            .to_der()
            .map_err(|e| ErreurErs::Illisible(e.to_string()))?;
        let jeton = verifier_jeton(&jeton_der, &racine, None)
            .map_err(|e| invalide(format!("horodatage {rang} : {e}")))?;
        if let Some(p) = verifies.last() {
            if jeton.date < p.jeton.date {
                return Err(invalide(format!(
                    "horodatage {rang} daté du {} avant l'horodatage qu'il renouvelle ({})",
                    jeton.date, p.jeton.date
                )));
            }
            if let Some(fin) = &p.jeton.certificat_tsa_fin
                && jeton.date > *fin
            {
                return Err(invalide(format!(
                    "horodatage {rang} du {} postérieur à l'expiration ({fin}) du certificat de la TSA de l'horodatage {} : renouvellement trop tardif",
                    jeton.date, p.rang
                )));
            }
        }
        verifies.push(HorodatageVerifie {
            rang,
            objet: couvert,
            racine,
            jeton,
        });
        couvert = sha512(&jeton_der);
    }
    Ok(verifies)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn chemin_reduit_exemple_rfc() {
        // Figure 1 de la RFC 4998 : h12 = H(h1, h2abc), h123 = H(h12, h3).
        let (h1, h2a, h2b, h2c, h3) = (
            sha512(b"d1"),
            sha512(b"d2a"),
            sha512(b"d2b"),
            sha512(b"d2c"),
            sha512(b"d3"),
        );
        let h2abc = noeud(&[h2a, h2b, h2c]);
        let h123 = noeud(&[noeud(&[h1, h2abc]), h3]);
        assert_eq!(racine_chemin(&h1, &[vec![h2abc, h1], vec![h3]]), Some(h123));
        assert_eq!(
            racine_chemin(&h2b, &[vec![h2b, h2c, h2a], vec![h1], vec![h3]]),
            Some(h123)
        );
        assert_eq!(racine_chemin(&h3, &[vec![h2abc, h1], vec![h3]]), None);
        assert_eq!(racine_chemin(&h1, &[]), None);
    }

    #[test]
    fn der_relu_a_l_identique() {
        let jeton = Any::new(der::Tag::Sequence, vec![0x05, 0x00]).unwrap();
        let ers = EvidenceRecord {
            version: VERSION_ERS,
            digest_algorithms: vec![algorithme_sha512()],
            crypto_infos: None,
            encryption_info: None,
            archive_time_stamp_sequence: vec![vec![ArchiveTimeStamp {
                digest_algorithm: Some(algorithme_sha512()),
                attributes: None,
                reduced_hashtree: Some(vec![vec![
                    OctetString::new(sha512(b"a").octets().to_vec()).unwrap(),
                ]]),
                time_stamp: jeton,
            }]],
        };
        let der = encoder(&ers).unwrap();
        // [0] IMPLICIT AlgorithmIdentifier : étiquette contextuelle construite 0xA0.
        assert!(der.windows(2).any(|w| w == [0xA0, 0x0B]), "{der:02x?}");
        assert_eq!(lire(&der).unwrap(), ers);
        assert_eq!(controler_structure(&ers).unwrap().len(), 1);
        // Deux chaînes : renouvellement d'arbre non pris en charge.
        let mut deux = ers.clone();
        deux.archive_time_stamp_sequence.push(Vec::new());
        assert!(matches!(
            controler_structure(&deux),
            Err(ErreurErs::NonPriseEnCharge(_))
        ));
        // Jeton illisible : preuve invalide.
        assert!(matches!(
            verifier(&der, &sha512(b"a")),
            Err(ErreurErs::Invalide(_))
        ));
    }
}
