// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Chaînage par source et scellement (MS § 3.3 et § 4.3 ; ADR 0002).
//!
//! **Une seule chaîne par source**, tous types confondus : `seq` strictement contigu, `prev_hash`
//! = hash de `(source, seq − 1)` ou genèse pour `seq = 1`. En plus, `num_doc` est contigu par
//! `(source, type_enr)` et `prev_type_hash` forme une chaîne secondaire par type.
//!
//! ```text
//! cadre(H, C) = "FR-TILO/ENR/1\0" ‖ be16(hash_alg) ‖ be16(canon_v) ‖ lv16(source_id) ‖ be64(seq)
//!             ‖ lv16(type_enr) ‖ be64(num_doc) ‖ lv16(politique_id) ‖ lv16(prev_hash)
//!             ‖ lv16(prev_type_hash | vide) ‖ lv32(C)
//! hash(H, C)  = SHA-512(cadre(H, C))
//! ```
//!
//! Le scellement est **pur** : [`EtatChaine::sceller`] ne modifie rien ; l'appelant (stockage)
//! appelle [`EtatChaine::avancer`] après la validation durable de la transaction. Une allocation
//! abandonnée ne consomme donc aucun numéro (ADR 0002, LEG-INALT-03, CLAUDE.md règle 8).

pub mod chronologie;
mod verification;

pub use verification::{
    Anomalie, ContexteVerification, NatureAnomalie, RapportVerification, TeteAttendue,
    verifier_chaine,
};

use std::collections::BTreeMap;

use crate::canon::{self, CANON_V, ErreurCanon, ValeurCanonique};
use crate::domaine::{Cadre, Domaine, ErreurCadre};
use crate::hachage::{AlgoHachage, Empreinte512, sha512};
use crate::numerotation::{
    ErreurNumerotation, NatureSource, NumDoc, PolitiqueId, Seq, Siren, SourceId, TypeEnr,
};
use crate::politique::PolitiqueVerification;
use crate::signature::{
    AlgId, ErreurSignature, KeyId, RoleSignature, Signataire, SignatureEnregistrement,
    message_a_signer,
};

/// En-tête haché d'un enregistrement (MS § 3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnTete {
    /// Source (flux de numérotation).
    pub source_id: SourceId,
    /// Position dans la chaîne de la source.
    pub seq: Seq,
    /// Type d'enregistrement.
    pub type_enr: TypeEnr,
    /// Numéro sans trou par (source, type).
    pub num_doc: NumDoc,
    /// Algorithme de hachage.
    pub hash_alg: AlgoHachage,
    /// Version du canonicaliseur.
    pub canon_v: u16,
    /// Politique déclarée.
    pub politique_id: PolitiqueId,
    /// Hash de l'enregistrement précédent de la source (ou genèse).
    pub prev_hash: Empreinte512,
    /// Hash du précédent du même type dans la source, absent pour le premier.
    pub prev_type_hash: Option<Empreinte512>,
}

/// Enregistrement scellé : en-tête, canon, hash et signatures (hors hash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnregistrementScelle {
    /// En-tête.
    pub en_tete: EnTete,
    /// Charge canonique.
    pub canon: Vec<u8>,
    /// Hash stocké.
    pub hash: Empreinte512,
    /// Signatures (N ≥ 1).
    pub signatures: Vec<SignatureEnregistrement>,
}

/// Référence cryptographique à un enregistrement (jamais un simple identifiant).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefEnregistrement {
    /// Source.
    pub source_id: SourceId,
    /// Position.
    pub seq: Seq,
    /// Hash.
    pub hash: Empreinte512,
}

impl EnregistrementScelle {
    /// Référence (source, seq, hash) de l'enregistrement.
    #[must_use]
    pub fn reference(&self) -> RefEnregistrement {
        RefEnregistrement {
            source_id: self.en_tete.source_id.clone(),
            seq: self.en_tete.seq,
            hash: self.hash,
        }
    }
}

/// Erreurs de chaînage et de scellement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurScellement {
    /// Numérotation.
    #[error(transparent)]
    Numerotation(#[from] ErreurNumerotation),
    /// Encodage du cadre.
    #[error(transparent)]
    Cadre(#[from] ErreurCadre),
    /// Canon invalide.
    #[error("canon invalide : {0}")]
    Canon(#[from] ErreurCanon),
    /// Le canon n'est pas un objet `{"t": type_enr, "v": canon_v, …}`.
    #[error("le canon doit être un objet dont « t » vaut {type_enr:?} et « v » vaut {canon_v}")]
    CanonEnTeteIncoherent {
        /// Type attendu.
        type_enr: String,
        /// Version attendue.
        canon_v: u16,
    },
    /// Algorithme de hachage non pris en charge.
    #[error("algorithme de hachage {0} non pris en charge")]
    HashNonPrisEnCharge(AlgoHachage),
    /// Version de canon non prise en charge.
    #[error("version de canon {0} non prise en charge")]
    CanonVNonPriseEnCharge(u16),
    /// Politique réservée à l'autre mode.
    #[error("politique {politique} incompatible avec le mode de la source {source_id}")]
    PolitiqueModeIncoherent {
        /// Politique.
        politique: String,
        /// Source.
        source_id: String,
    },
    /// Politique plus ancienne que la dernière utilisée par la source.
    #[error(
        "politique {politique} (rang {rang}) antérieure à la dernière utilisée (rang {dernier})"
    )]
    PolitiqueRetrogradee {
        /// Politique.
        politique: String,
        /// Rang de la politique.
        rang: u32,
        /// Dernier rang utilisé.
        dernier: u32,
    },
    /// Aucun signataire pour un algorithme exigé (refus d'une signature unique, ADR 0001 règle 1).
    #[error("aucun signataire pour l'algorithme exigé {0}")]
    SignataireManquant(AlgId),
    /// Signataire d'un algorithme non accepté par la politique.
    #[error("algorithme {0} non accepté par la politique")]
    AlgorithmeNonAccepte(AlgId),
    /// Échec de signature.
    #[error(transparent)]
    Signature(#[from] ErreurSignature),
    /// Signature de taille inattendue.
    #[error("signature {alg} de {taille} octets (taille inattendue)")]
    TailleSignature {
        /// Algorithme.
        alg: AlgId,
        /// Taille obtenue.
        taille: usize,
    },
    /// Canon d'un enregistrement `JET` non conforme au catalogue (INV-INALT-08).
    #[error("événement JET non conforme : {0}")]
    JetNonConforme(String),
    /// L'enregistrement ne prolonge pas la tête de chaîne.
    #[error("l'enregistrement ne prolonge pas la tête de chaîne : {0}")]
    NonContigu(&'static str),
}

/// Paramètres de la genèse d'une source (MS § 4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParametresGenese {
    /// SIREN de l'assujetti.
    pub siren: Siren,
    /// Source.
    pub source_id: SourceId,
    /// Clé ML-DSA-87 d'enrôlement.
    pub key_id_pq: KeyId,
    /// Clé ECDSA P-384 d'enrôlement.
    pub key_id_cl: KeyId,
    /// Tête de la source remplacée, en cas de source successeur.
    pub tete_source_precedente: Option<Empreinte512>,
}

/// Hash de genèse :
/// `SHA-512("FR-TILO/GENESE/1\0" ‖ lv16(siren) ‖ lv16(source_id) ‖ lv16(nature)
/// ‖ lv16(key_id_pq) ‖ lv16(key_id_cl) ‖ lv16(tete_precedente | vide))`.
/// Le préfixe de domaine dépend du mode de la source (`FR-TILO-ECOLE` pour `F-*`).
pub fn genese(parametres: &ParametresGenese) -> Result<Empreinte512, ErreurCadre> {
    let mode = parametres.source_id.mode();
    let mut cadre = Cadre::nouveau(Domaine::Genese, mode);
    cadre
        .lv16(parametres.siren.as_str().as_bytes())?
        .lv16(parametres.source_id.as_str().as_bytes())?
        .lv16(parametres.source_id.nature().code().as_bytes())?
        .lv16(parametres.key_id_pq.octets())?
        .lv16(parametres.key_id_cl.octets())?
        .lv16(
            parametres
                .tete_source_precedente
                .as_ref()
                .map_or(&[] as &[u8], |h| h.octets().as_slice()),
        )?;
    Ok(sha512(&cadre.fin()))
}

/// Cadre binaire haché d'un enregistrement.
pub fn cadre_enregistrement(en_tete: &EnTete, canon: &[u8]) -> Result<Vec<u8>, ErreurCadre> {
    let mut cadre = Cadre::nouveau(Domaine::Enregistrement, en_tete.source_id.mode());
    cadre
        .be16(en_tete.hash_alg.code())
        .be16(en_tete.canon_v)
        .lv16(en_tete.source_id.as_str().as_bytes())?
        .be64(en_tete.seq.get())
        .lv16(en_tete.type_enr.as_str().as_bytes())?
        .be64(en_tete.num_doc.get())
        .lv16(en_tete.politique_id.as_str().as_bytes())?
        .lv16(en_tete.prev_hash.octets())?
        .lv16(
            en_tete
                .prev_type_hash
                .as_ref()
                .map_or(&[] as &[u8], |h| h.octets().as_slice()),
        )?
        .lv32(canon)?;
    Ok(cadre.fin())
}

/// Hash d'un enregistrement (refuse un `hash_alg` non pris en charge).
pub fn hash_enregistrement(
    en_tete: &EnTete,
    canon: &[u8],
) -> Result<Empreinte512, ErreurScellement> {
    if !en_tete.hash_alg.est_pris_en_charge() {
        return Err(ErreurScellement::HashNonPrisEnCharge(en_tete.hash_alg));
    }
    Ok(sha512(&cadre_enregistrement(en_tete, canon)?))
}

/// Contrôle le canon pour `canon_v = 1` : canonique, objet racine avec `t = type_enr` et
/// `v = canon_v` (MS § 4.1 règle 1 ; hypothèse : `v` porte la version de canon).
pub fn controler_canon(
    canon_v: u16,
    type_enr: &TypeEnr,
    canon: &[u8],
) -> Result<ValeurCanonique, ErreurScellement> {
    if canon_v != CANON_V {
        return Err(ErreurScellement::CanonVNonPriseEnCharge(canon_v));
    }
    let valeur = canon::decoder(canon)?;
    let coherent = valeur.en_objet().is_some_and(|m| {
        m.get("t").and_then(ValeurCanonique::en_chaine) == Some(type_enr.as_str())
            && m.get("v").and_then(ValeurCanonique::en_entier) == Some(i64::from(canon_v))
    });
    if coherent {
        Ok(valeur)
    } else {
        Err(ErreurScellement::CanonEnTeteIncoherent {
            type_enr: type_enr.as_str().to_owned(),
            canon_v,
        })
    }
}

/// Tête d'une chaîne : dernière position, hash, compteurs par type, dernier rang de politique.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EtatChaine {
    pub(crate) source_id: SourceId,
    pub(crate) genese: Empreinte512,
    pub(crate) dernier: Option<(Seq, Empreinte512)>,
    pub(crate) par_type: BTreeMap<TypeEnr, (NumDoc, Empreinte512)>,
    pub(crate) dernier_rang_politique: Option<u32>,
}

impl EtatChaine {
    /// Chaîne vide d'une source, à partir de sa genèse.
    #[must_use]
    pub fn depuis_genese(source_id: SourceId, genese: Empreinte512) -> Self {
        EtatChaine {
            source_id,
            genese,
            dernier: None,
            par_type: BTreeMap::new(),
            dernier_rang_politique: None,
        }
    }

    /// Reprise à un point connu (vérification d'un segment après purge ou archive).
    #[must_use]
    pub fn reprise(
        source_id: SourceId,
        genese: Empreinte512,
        dernier: (Seq, Empreinte512),
        par_type: BTreeMap<TypeEnr, (NumDoc, Empreinte512)>,
        dernier_rang_politique: Option<u32>,
    ) -> Self {
        EtatChaine {
            source_id,
            genese,
            dernier: Some(dernier),
            par_type,
            dernier_rang_politique,
        }
    }

    /// Source de la chaîne.
    #[must_use]
    pub const fn source_id(&self) -> &SourceId {
        &self.source_id
    }

    /// Dernière position et son hash.
    #[must_use]
    pub const fn tete(&self) -> Option<(Seq, Empreinte512)> {
        self.dernier
    }

    /// Hash attendu dans `prev_hash` du prochain enregistrement.
    #[must_use]
    pub fn prev_hash_attendu(&self) -> Empreinte512 {
        self.dernier.map_or(self.genese, |(_, h)| h)
    }

    /// Prochaine position.
    pub fn prochain_seq(&self) -> Result<Seq, ErreurNumerotation> {
        self.dernier.map_or(Ok(Seq::PREMIER), |(s, _)| s.succ())
    }

    /// Prochain numéro et `prev_type_hash` pour un type.
    pub fn prochain_num_doc(
        &self,
        type_enr: &TypeEnr,
    ) -> Result<(NumDoc, Option<Empreinte512>), ErreurNumerotation> {
        match self.par_type.get(type_enr) {
            None => Ok((NumDoc::PREMIER, None)),
            Some((n, h)) => Ok((n.succ()?, Some(*h))),
        }
    }

    /// Prépare l'en-tête du prochain enregistrement (sans rien modifier).
    pub fn preparer(
        &self,
        type_enr: TypeEnr,
        politique: &PolitiqueVerification,
    ) -> Result<EnTete, ErreurScellement> {
        let mode_formation = self.source_id.nature() == NatureSource::Formation;
        if politique.ecole() != mode_formation {
            return Err(ErreurScellement::PolitiqueModeIncoherent {
                politique: politique.id().as_str().to_owned(),
                source_id: self.source_id.as_str().to_owned(),
            });
        }
        if let Some(dernier) = self
            .dernier_rang_politique
            .filter(|r| politique.rang() < *r)
        {
            return Err(ErreurScellement::PolitiqueRetrogradee {
                politique: politique.id().as_str().to_owned(),
                rang: politique.rang(),
                dernier,
            });
        }
        if !politique.admet_hash(AlgoHachage::SHA512) {
            return Err(ErreurScellement::HashNonPrisEnCharge(AlgoHachage::SHA512));
        }
        if !politique.admet_canon(CANON_V) {
            return Err(ErreurScellement::CanonVNonPriseEnCharge(CANON_V));
        }
        let (num_doc, prev_type_hash) = self.prochain_num_doc(&type_enr)?;
        Ok(EnTete {
            source_id: self.source_id.clone(),
            seq: self.prochain_seq()?,
            type_enr,
            num_doc,
            hash_alg: AlgoHachage::SHA512,
            canon_v: CANON_V,
            politique_id: politique.id().clone(),
            prev_hash: self.prev_hash_attendu(),
            prev_type_hash,
        })
    }

    /// Scelle le prochain enregistrement : contrôle du canon, hash, une signature `EMETTEUR` par
    /// signataire. Refuse s'il manque un algorithme exigé par la politique (ADR 0001 règle 1).
    /// Ne modifie pas l'état : appeler [`EtatChaine::avancer`] après validation durable.
    // F-FIS-01 : Chaînage et double signature.
    pub fn sceller(
        &self,
        type_enr: TypeEnr,
        canon: Vec<u8>,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurScellement> {
        if let Some(s) = signataires.iter().find(|s| !politique.accepte(s.alg_id())) {
            return Err(ErreurScellement::AlgorithmeNonAccepte(s.alg_id()));
        }
        if let Some(alg) = politique
            .algs_obligatoires()
            .iter()
            .find(|alg| !signataires.iter().any(|s| s.alg_id() == **alg))
        {
            return Err(ErreurScellement::SignataireManquant(*alg));
        }
        let en_tete = self.preparer(type_enr, politique)?;
        controler_canon(en_tete.canon_v, &en_tete.type_enr, &canon)?;
        if en_tete.type_enr == TypeEnr::JET {
            // INV-INALT-08 : aucun JET hors catalogue, même par l'API générique.
            let evenement = crate::jet::EvenementJet::depuis_canon(&canon)
                .and_then(|e| e.valider().map(|()| e))
                .map_err(|e| ErreurScellement::JetNonConforme(e.to_string()))?;
            if evenement.source_id != en_tete.source_id {
                return Err(ErreurScellement::JetNonConforme(
                    "source de l'événement différente de celle de la chaîne".to_owned(),
                ));
            }
        }
        let hash = hash_enregistrement(&en_tete, &canon)?;
        let mode = en_tete.source_id.mode();
        let mut signatures = Vec::with_capacity(signataires.len());
        for signataire in signataires {
            let alg_id = signataire.alg_id();
            let key_id = signataire.key_id();
            let tbs = message_a_signer(
                mode,
                alg_id,
                &key_id,
                RoleSignature::Emetteur,
                en_tete.hash_alg,
                &hash,
                &en_tete.politique_id,
            )?;
            let valeur = signataire.signer(&tbs)?;
            if alg_id.taille_signature() != Some(valeur.len()) {
                return Err(ErreurScellement::TailleSignature {
                    alg: alg_id,
                    taille: valeur.len(),
                });
            }
            signatures.push(SignatureEnregistrement {
                alg_id,
                key_id,
                role: RoleSignature::Emetteur,
                valeur,
            });
        }
        Ok(EnregistrementScelle {
            en_tete,
            canon,
            hash,
            signatures,
        })
    }

    /// Avance la tête après validation durable de l'enregistrement ; refuse s'il ne prolonge pas
    /// exactement la tête courante.
    pub fn avancer(
        &mut self,
        enregistrement: &EnregistrementScelle,
        politique: &PolitiqueVerification,
    ) -> Result<(), ErreurScellement> {
        let h = &enregistrement.en_tete;
        if h.source_id != self.source_id {
            return Err(ErreurScellement::NonContigu("source différente"));
        }
        if h.seq != self.prochain_seq()? {
            return Err(ErreurScellement::NonContigu("seq non contigu"));
        }
        if h.prev_hash != self.prev_hash_attendu() {
            return Err(ErreurScellement::NonContigu(
                "prev_hash différent de la tête",
            ));
        }
        if (h.num_doc, h.prev_type_hash) != self.prochain_num_doc(&h.type_enr)? {
            return Err(ErreurScellement::NonContigu(
                "num_doc ou prev_type_hash non contigu",
            ));
        }
        if h.politique_id != *politique.id() {
            return Err(ErreurScellement::NonContigu(
                "politique différente de celle déclarée",
            ));
        }
        if hash_enregistrement(h, &enregistrement.canon)? != enregistrement.hash {
            return Err(ErreurScellement::NonContigu(
                "hash incohérent avec le contenu",
            ));
        }
        self.dernier = Some((h.seq, enregistrement.hash));
        self.par_type
            .insert(h.type_enr.clone(), (h.num_doc, enregistrement.hash));
        self.dernier_rang_politique = Some(
            self.dernier_rang_politique
                .map_or(politique.rang(), |r| r.max(politique.rang())),
        );
        Ok(())
    }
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

    fn en_tete_exemple() -> EnTete {
        EnTete {
            source_id: SourceId::nouveau("P-E01-P03").unwrap(),
            seq: Seq::depuis_lecture(42).unwrap(),
            type_enr: TypeEnr::TICKET,
            num_doc: NumDoc::depuis_lecture(12_345).unwrap(),
            hash_alg: AlgoHachage::SHA512,
            canon_v: 1,
            politique_id: PolitiqueId::nouveau("POL-FR-2027-1").unwrap(),
            prev_hash: Empreinte512::depuis_octets([0xaa; 64]),
            prev_type_hash: None,
        }
    }

    #[test]
    fn cadre_et_hash_figes() {
        let canon = br#"{"t":"TICKET","v":1}"#;
        let cadre = cadre_enregistrement(&en_tete_exemple(), canon).unwrap();
        insta::assert_snapshot!("cadre_enr_exemple_hex", hex::encode(&cadre));
        insta::assert_snapshot!(
            "hash_enr_exemple",
            hash_enregistrement(&en_tete_exemple(), canon)
                .unwrap()
                .en_hex()
        );
    }

    #[test]
    fn genese_figee_et_mode() {
        let p = ParametresGenese {
            siren: Siren::nouveau("123456789").unwrap(),
            source_id: SourceId::nouveau("P-E01-P03").unwrap(),
            key_id_pq: KeyId::depuis_octets([1; 64]),
            key_id_cl: KeyId::depuis_octets([2; 64]),
            tete_source_precedente: None,
        };
        insta::assert_snapshot!("genese_exemple", genese(&p).unwrap().en_hex());
        let mut successeur = p.clone();
        successeur.source_id = SourceId::nouveau("P-E01-P03B").unwrap();
        successeur.tete_source_precedente = Some(Empreinte512::depuis_octets([3; 64]));
        assert_ne!(genese(&p).unwrap(), genese(&successeur).unwrap());
        let mut formation = p.clone();
        formation.source_id = SourceId::nouveau("F-E01-P03").unwrap();
        assert_ne!(genese(&p).unwrap(), genese(&formation).unwrap());
    }

    #[test]
    fn hash_alg_inconnu_refuse() {
        let mut h = en_tete_exemple();
        h.hash_alg = AlgoHachage::depuis_code(2);
        assert!(matches!(
            hash_enregistrement(&h, b"{}"),
            Err(ErreurScellement::HashNonPrisEnCharge(_))
        ));
    }

    #[test]
    fn controle_du_canon() {
        assert!(controler_canon(1, &TypeEnr::TICKET, br#"{"t":"TICKET","v":1}"#).is_ok());
        assert!(controler_canon(1, &TypeEnr::JET, br#"{"t":"TICKET","v":1}"#).is_err());
        assert!(controler_canon(1, &TypeEnr::TICKET, br#"{"t":"TICKET","v":2}"#).is_err());
        assert!(controler_canon(1, &TypeEnr::TICKET, br#"["TICKET"]"#).is_err());
        assert!(controler_canon(2, &TypeEnr::TICKET, br#"{"t":"TICKET","v":1}"#).is_err());
    }
}
