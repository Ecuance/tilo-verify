// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Accusé de réception signé d'un lot de synchronisation (MS § 7.2 étapes 5-6, § 7.3, § 7.4).
//!
//! À l'acceptation d'un lot, le serveur scelle dans **sa** chaîne (`SRV-<etab>`, en ajout seul)
//! un enregistrement de type `ACCUSE_RECEPTION`, doublement signé ML-DSA-87 + ECDSA P-384 par ses
//! clés (ADR 0001 règle 1), puis le renvoie au poste. Le poste le vérifie avant de l'enregistrer :
//! l'accusé prouve qu'à `horodatage` (heure serveur) le serveur détenait la chaîne du poste
//! jusqu'à `a_seq`, de tête `tete_hash` (le chaînage engage tous les enregistrements antérieurs).
//!
//! Canon `ACCUSE_RECEPTION`, `v = 1` (schéma fermé, MS § 4.1) : `t`, `v`, `source_id` (source
//! acquittée), `de_seq`, `a_seq` (plage acceptée), `tete_hash` (hash de `a_seq`, hexadécimal),
//! `horodatage` (heure serveur), `serveur_id` (source serveur signataire, égale à celle de
//! l'en-tête), `idempotent` (rien d'ajouté : renvoi d'un lot déjà reçu), `version_logicielle`
//! (CLAUDE.md règle 10).
//!
//! Écart avec la conception : MS § 7.2 nomme cet enregistrement `LOT_INGESTION` et y ajoute la
//! racine de Merkle des hashes du lot ; le nom `ACCUSE_RECEPTION` et l'absence de racine (la tête
//! chaînée suffit à engager le lot) sont **provisoires**, à arbitrer (décision ouverte).
//!
//! Exigences : LEG-INALT-01, LEG-SECU-*, INV-INALT-02, INV-INALT-10 (tête serveur ≥ tout ACK),
//! ADR 0001 (double signature, SHA-512, crypto-agilité `alg_id` / `key_id`).

use std::collections::{BTreeMap, BTreeSet};

use crate::canon::{self, CANON_V, ErreurCanon, ValeurCanonique};
use crate::chaine::{
    ContexteVerification, EnregistrementScelle, ErreurScellement, EtatChaine, controler_canon,
    hash_enregistrement,
};
use crate::domaine::ErreurCadre;
use crate::hachage::Empreinte512;
use crate::jet::VersionLogicielle;
use crate::numerotation::{NatureSource, Seq, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::signature::{AlgId, ErreurVerification, RoleSignature, Signataire, message_a_signer};
use crate::temps::Horodatage;

/// Type d'enregistrement de l'accusé (chaîne serveur, classe `TRACE` : jamais purgé).
pub const TYPE_ACCUSE: &str = "ACCUSE_RECEPTION";

/// Champs du canon `ACCUSE_RECEPTION` v1 (schéma fermé).
const CHAMPS: [&str; 10] = [
    "t",
    "v",
    "source_id",
    "de_seq",
    "a_seq",
    "tete_hash",
    "horodatage",
    "serveur_id",
    "idempotent",
    "version_logicielle",
];

/// Type d'enregistrement `ACCUSE_RECEPTION`.
pub fn type_accuse() -> Result<TypeEnr, ErreurAccuse> {
    TypeEnr::nouveau(TYPE_ACCUSE).map_err(|e| ErreurAccuse::ValeurInvalide {
        champ: "t",
        raison: e.to_string(),
    })
}

/// Erreurs de construction, de lecture ou de vérification d'un accusé.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurAccuse {
    /// Canon illisible ou non canonique.
    #[error("canon : {0}")]
    Canon(#[from] ErreurCanon),
    /// Champ obligatoire absent.
    #[error("champ obligatoire absent : {0}")]
    ChampManquant(&'static str),
    /// Champ hors schéma.
    #[error("champ inconnu : {0}")]
    ChampInconnu(String),
    /// Valeur invalide.
    #[error("valeur invalide pour {champ} : {raison}")]
    ValeurInvalide {
        /// Champ.
        champ: &'static str,
        /// Raison.
        raison: String,
    },
    /// Scellement impossible.
    #[error("scellement : {0}")]
    Scellement(#[from] ErreurScellement),
    /// Encodage du cadre de signature impossible.
    #[error("cadre : {0}")]
    Cadre(#[from] ErreurCadre),
    /// L'enregistrement reçu n'est pas un accusé.
    #[error("type d'enregistrement {0} au lieu de ACCUSE_RECEPTION")]
    TypeInattendu(String),
    /// L'accusé ne dit pas ce que le poste attend (source, tête, signataire).
    #[error("accusé incohérent : {0}")]
    Incoherent(String),
    /// Hash recalculé différent du hash déclaré (INV-INALT-01).
    #[error("hash de l'accusé incorrect")]
    HashIncorrect,
    /// Politique déclarée inconnue de cette version.
    #[error("politique {0} inconnue")]
    PolitiqueInconnue(String),
    /// Algorithme de hachage ou version de canon non admis par la politique.
    #[error("hash_alg ou canon_v non admis par la politique")]
    ParametresNonAdmis,
    /// Algorithme de signature refusé par la politique ou non pris en charge.
    #[error("signature {idx} : algorithme {alg} non accepté")]
    AlgorithmeNonAccepte {
        /// Rang de la signature.
        idx: usize,
        /// Algorithme.
        alg: AlgId,
    },
    /// Clé absente du trousseau du serveur ou non autorisée pour ce serveur et cet algorithme.
    #[error("signature {idx} : clé {key_id} inconnue ou non autorisée")]
    CleNonAutorisee {
        /// Rang de la signature.
        idx: usize,
        /// Identifiant court de la clé.
        key_id: String,
    },
    /// Aucun vérificateur fourni pour l'algorithme.
    #[error("aucun vérificateur pour {0}")]
    VerificateurManquant(AlgId),
    /// Signature invalide.
    #[error("signature {idx} invalide : {erreur}")]
    SignatureInvalide {
        /// Rang de la signature.
        idx: usize,
        /// Détail.
        erreur: ErreurVerification,
    },
    /// Signature exigée par la politique absente (ADR 0001 : jamais un classique seul).
    #[error("signature {0} exigée par la politique absente")]
    SignatureManquante(AlgId),
}

fn invalide(champ: &'static str, raison: impl ToString) -> ErreurAccuse {
    ErreurAccuse::ValeurInvalide {
        champ,
        raison: raison.to_string(),
    }
}

/// Contenu d'un accusé de réception.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccuseReception {
    /// Source dont le lot est acquitté (poste ou poste virtuel web).
    pub source_id: SourceId,
    /// Premier `seq` acquitté.
    pub de_seq: Seq,
    /// Dernier `seq` acquitté.
    pub a_seq: Seq,
    /// Hash de l'enregistrement `a_seq` de la source.
    pub tete_hash: Empreinte512,
    /// Heure serveur de réception (fournie par l'appelant : crate sans horloge).
    pub horodatage: Horodatage,
    /// Source serveur signataire (`SRV-<etab>` ou `SRV-A`).
    pub serveur_id: SourceId,
    /// Rien n'a été ajouté : tout le lot était déjà présent à l'identique (MS § 7.3).
    pub idempotent: bool,
    /// Version du serveur (CLAUDE.md règle 10).
    pub version_logicielle: VersionLogicielle,
}

fn entier(champ: &'static str, valeur: u64) -> Result<ValeurCanonique, ErreurAccuse> {
    i64::try_from(valeur)
        .map(ValeurCanonique::Entier)
        .map_err(|_| invalide(champ, "hors de la plage des entiers canoniques"))
}

impl AccuseReception {
    /// Contrôle les règles de l'accusé : plage ordonnée, signataire de nature serveur, source
    /// acquittée de nature poste ou web (le mode formation a son stockage séparé, CLAUDE.md
    /// règle 4 : une source `F-*` n'est jamais acquittée dans une chaîne serveur réelle).
    pub fn valider(&self) -> Result<(), ErreurAccuse> {
        if self.de_seq > self.a_seq {
            return Err(invalide("de_seq", "de_seq supérieur à a_seq"));
        }
        if !matches!(
            self.serveur_id.nature(),
            NatureSource::ServeurEtablissement | NatureSource::ServeurAssujetti
        ) {
            return Err(invalide("serveur_id", "source de nature serveur attendue"));
        }
        if !matches!(
            self.source_id.nature(),
            NatureSource::Poste | NatureSource::Web
        ) {
            return Err(invalide(
                "source_id",
                "seules les sources de poste ou web sont acquittées",
            ));
        }
        Ok(())
    }

    /// Canon `ACCUSE_RECEPTION` v1.
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurAccuse> {
        self.valider()?;
        let valeur = ValeurCanonique::objet([
            ("t", ValeurCanonique::chaine(TYPE_ACCUSE)),
            ("v", ValeurCanonique::Entier(i64::from(CANON_V))),
            (
                "source_id",
                ValeurCanonique::chaine(self.source_id.as_str()),
            ),
            ("de_seq", entier("de_seq", self.de_seq.get())?),
            ("a_seq", entier("a_seq", self.a_seq.get())?),
            (
                "tete_hash",
                ValeurCanonique::chaine(&self.tete_hash.en_hex()),
            ),
            (
                "horodatage",
                ValeurCanonique::chaine(&self.horodatage.en_rfc3339()),
            ),
            (
                "serveur_id",
                ValeurCanonique::chaine(self.serveur_id.as_str()),
            ),
            ("idempotent", ValeurCanonique::Booleen(self.idempotent)),
            (
                "version_logicielle",
                ValeurCanonique::chaine(self.version_logicielle.as_str()),
            ),
        ]);
        Ok(canon::encoder(&valeur)?)
    }

    /// Lit un canon `ACCUSE_RECEPTION` v1 (schéma fermé, lecture stricte).
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurAccuse> {
        let valeur = canon::decoder(octets)?;
        let objet = valeur
            .en_objet()
            .ok_or_else(|| invalide("racine", "objet attendu"))?;
        if let Some(inconnu) = objet.keys().find(|k| !CHAMPS.contains(&k.as_str())) {
            return Err(ErreurAccuse::ChampInconnu(inconnu.clone()));
        }
        let lecteur = Lecteur(objet);
        if lecteur.chaine("t")? != TYPE_ACCUSE {
            return Err(invalide("t", "ACCUSE_RECEPTION attendu"));
        }
        if lecteur.entier("v")? != u64::from(CANON_V) {
            return Err(invalide("v", "version de canon non prise en charge"));
        }
        let seq = |champ: &'static str| -> Result<Seq, ErreurAccuse> {
            Seq::depuis_lecture(lecteur.entier(champ)?).map_err(|e| invalide(champ, e))
        };
        let source = |champ: &'static str| -> Result<SourceId, ErreurAccuse> {
            SourceId::nouveau(lecteur.chaine(champ)?).map_err(|e| invalide(champ, e))
        };
        let accuse = AccuseReception {
            source_id: source("source_id")?,
            de_seq: seq("de_seq")?,
            a_seq: seq("a_seq")?,
            tete_hash: Empreinte512::depuis_hex(lecteur.chaine("tete_hash")?)
                .map_err(|e| invalide("tete_hash", e))?,
            horodatage: Horodatage::depuis_rfc3339(lecteur.chaine("horodatage")?)
                .map_err(|e| invalide("horodatage", e))?,
            serveur_id: source("serveur_id")?,
            idempotent: lecteur.booleen("idempotent")?,
            version_logicielle: VersionLogicielle::nouvelle(lecteur.chaine("version_logicielle")?)
                .map_err(|e| invalide("version_logicielle", e))?,
        };
        accuse.valider()?;
        Ok(accuse)
    }

    /// Scelle l'accusé dans la chaîne du serveur (`etat` doit être celle de `serveur_id`) avec
    /// les signataires du serveur. Ne modifie pas l'état : appeler [`EtatChaine::avancer`] après
    /// validation durable.
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurAccuse> {
        if etat.source_id() != &self.serveur_id {
            return Err(ErreurAccuse::Incoherent(format!(
                "chaîne {} au lieu de {}",
                etat.source_id(),
                self.serveur_id
            )));
        }
        let canon = self.canoniser()?;
        Ok(etat.sceller(type_accuse()?, canon, politique, signataires)?)
    }
}

struct Lecteur<'a>(&'a BTreeMap<String, ValeurCanonique>);

impl Lecteur<'_> {
    fn valeur(&self, champ: &'static str) -> Result<&ValeurCanonique, ErreurAccuse> {
        self.0.get(champ).ok_or(ErreurAccuse::ChampManquant(champ))
    }

    fn chaine(&self, champ: &'static str) -> Result<&str, ErreurAccuse> {
        self.valeur(champ)?
            .en_chaine()
            .ok_or_else(|| invalide(champ, "chaîne attendue"))
    }

    fn entier(&self, champ: &'static str) -> Result<u64, ErreurAccuse> {
        let n = self
            .valeur(champ)?
            .en_entier()
            .ok_or_else(|| invalide(champ, "entier attendu"))?;
        u64::try_from(n).map_err(|_| invalide(champ, "entier positif attendu"))
    }

    fn booleen(&self, champ: &'static str) -> Result<bool, ErreurAccuse> {
        match self.valeur(champ)? {
            ValeurCanonique::Booleen(b) => Ok(*b),
            _ => Err(invalide(champ, "booléen attendu")),
        }
    }
}

/// Ce que le poste attend de l'accusé d'un lot qu'il vient d'envoyer.
#[derive(Clone, Copy, Debug)]
pub struct AccuseAttendu<'a> {
    /// Source du poste.
    pub source_id: &'a SourceId,
    /// Dernier `seq` du lot envoyé.
    pub a_seq: Seq,
    /// Hash local de l'enregistrement `a_seq`.
    pub tete_hash: &'a Empreinte512,
    /// Source serveur de confiance (signataire attendu).
    pub serveur_id: &'a SourceId,
}

/// Vérifie un accusé reçu du serveur, **avant** de l'enregistrer (poste) :
/// type, signataire attendu, politique, hash recalculé (INV-INALT-01), canon strict, cohérence
/// avec le lot envoyé (source, `a_seq`, tête), puis **toutes** les signatures sur le hash
/// recalculé, par toutes les implémentations fournies, avec des clés du trousseau autorisées pour
/// la source serveur ; chaque algorithme exigé par la politique doit être couvert par une
/// signature `EMETTEUR` valide (ADR 0001 règle 1).
///
/// Le chaînage de l'accusé dans la chaîne serveur n'est pas vérifiable par le poste (il n'en
/// détient pas la tête) : il l'est par `tilo-verify` sur la chaîne serveur.
pub fn verifier_accuse(
    enregistrement: &EnregistrementScelle,
    attendu: &AccuseAttendu<'_>,
    contexte: &ContexteVerification<'_>,
) -> Result<AccuseReception, ErreurAccuse> {
    let h = &enregistrement.en_tete;
    if h.type_enr.as_str() != TYPE_ACCUSE {
        return Err(ErreurAccuse::TypeInattendu(h.type_enr.as_str().to_owned()));
    }
    if &h.source_id != attendu.serveur_id {
        return Err(ErreurAccuse::Incoherent(format!(
            "signé par la chaîne {} au lieu de {}",
            h.source_id, attendu.serveur_id
        )));
    }
    let politique = contexte
        .politiques
        .obtenir(&h.politique_id)
        .ok_or_else(|| ErreurAccuse::PolitiqueInconnue(h.politique_id.as_str().to_owned()))?;
    if !h.hash_alg.est_pris_en_charge()
        || !politique.admet_hash(h.hash_alg)
        || !politique.admet_canon(h.canon_v)
        || politique.ecole()
    {
        return Err(ErreurAccuse::ParametresNonAdmis);
    }
    let hash = hash_enregistrement(h, &enregistrement.canon)?;
    if hash != enregistrement.hash {
        return Err(ErreurAccuse::HashIncorrect);
    }
    controler_canon(h.canon_v, &h.type_enr, &enregistrement.canon)?;
    let accuse = AccuseReception::depuis_canon(&enregistrement.canon)?;
    if accuse.serveur_id != h.source_id {
        return Err(ErreurAccuse::Incoherent(
            "serveur_id différent de la source de l'en-tête".to_owned(),
        ));
    }
    if &accuse.source_id != attendu.source_id {
        return Err(ErreurAccuse::Incoherent(format!(
            "acquitte la source {} au lieu de {}",
            accuse.source_id, attendu.source_id
        )));
    }
    if accuse.a_seq != attendu.a_seq {
        return Err(ErreurAccuse::Incoherent(format!(
            "acquitte jusqu'à {} au lieu de {}",
            accuse.a_seq, attendu.a_seq
        )));
    }
    if &accuse.tete_hash != attendu.tete_hash {
        return Err(ErreurAccuse::Incoherent(
            "hash de tête différent de l'enregistrement local".to_owned(),
        ));
    }

    let mode = h.source_id.mode();
    let mut couverts: BTreeSet<AlgId> = BTreeSet::new();
    for (idx, signature) in enregistrement.signatures.iter().enumerate() {
        let alg = signature.alg_id;
        if !alg.est_pris_en_charge() || !politique.accepte(alg) {
            return Err(ErreurAccuse::AlgorithmeNonAccepte { idx, alg });
        }
        let cle = contexte
            .trousseau
            .obtenir(&signature.key_id)
            .filter(|c| c.autorise(alg, &h.source_id))
            .ok_or_else(|| ErreurAccuse::CleNonAutorisee {
                idx,
                key_id: signature.key_id.court(),
            })?;
        let tbs = message_a_signer(
            mode,
            alg,
            &signature.key_id,
            signature.role,
            h.hash_alg,
            &hash,
            &h.politique_id,
        )?;
        let mut verifie = false;
        for verificateur in contexte.verificateurs.iter().filter(|v| v.alg_id() == alg) {
            verificateur
                .verifier(cle.spki_der(), &tbs, &signature.valeur)
                .map_err(|erreur| ErreurAccuse::SignatureInvalide { idx, erreur })?;
            verifie = true;
        }
        if !verifie {
            return Err(ErreurAccuse::VerificateurManquant(alg));
        }
        if signature.role == RoleSignature::Emetteur {
            couverts.insert(alg);
        }
    }
    if let Some(manquant) = politique
        .algs_obligatoires()
        .iter()
        .find(|alg| !couverts.contains(alg))
    {
        return Err(ErreurAccuse::SignatureManquante(*manquant));
    }
    Ok(accuse)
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
    use crate::politique::RegistrePolitiques;
    use crate::signature::{
        SignataireEcdsaP384, SignataireMlDsa87, Verificateur, verificateurs_croises,
    };
    use crate::trousseau::{CleVerification, Trousseau};

    struct Serveur {
        id: SourceId,
        pq: SignataireMlDsa87,
        cl: SignataireEcdsaP384,
        etat: EtatChaine,
    }

    fn serveur() -> Serveur {
        let id = SourceId::nouveau("SRV-E01").unwrap();
        Serveur {
            etat: EtatChaine::depuis_genese(id.clone(), Empreinte512::depuis_octets([3; 64])),
            id,
            pq: SignataireMlDsa87::generer().unwrap(),
            cl: SignataireEcdsaP384::generer().unwrap(),
        }
    }

    fn accuse(serveur: &SourceId) -> AccuseReception {
        AccuseReception {
            source_id: SourceId::nouveau("P-E01-P03").unwrap(),
            de_seq: Seq::depuis_lecture(1).unwrap(),
            a_seq: Seq::depuis_lecture(12).unwrap(),
            tete_hash: Empreinte512::depuis_octets([9; 64]),
            horodatage: Horodatage::depuis_rfc3339("2027-01-15T10:42:07.123Z").unwrap(),
            serveur_id: serveur.clone(),
            idempotent: false,
            version_logicielle: VersionLogicielle::nouvelle(&format!("0.1.0+{}", "ab".repeat(64)))
                .unwrap(),
        }
    }

    fn sceller(s: &Serveur, a: &AccuseReception) -> EnregistrementScelle {
        let signataires: [&dyn Signataire; 2] = [&s.pq, &s.cl];
        a.sceller(
            &s.etat,
            &PolitiqueVerification::pol_fr_2027_1(),
            &signataires,
        )
        .unwrap()
    }

    fn trousseau(s: &Serveur) -> Trousseau {
        let mut t = Trousseau::new();
        t.ajouter(CleVerification::depuis_signataire(
            &s.pq,
            Some(s.id.clone()),
        ))
        .unwrap();
        t.ajouter(CleVerification::depuis_signataire(
            &s.cl,
            Some(s.id.clone()),
        ))
        .unwrap();
        t
    }

    fn verifier(
        enr: &EnregistrementScelle,
        a: &AccuseReception,
        trousseau: &Trousseau,
    ) -> Result<AccuseReception, ErreurAccuse> {
        let politiques = RegistrePolitiques::par_defaut();
        let croises = verificateurs_croises();
        let verificateurs: Vec<&dyn Verificateur> =
            croises.iter().map(|v| v as &dyn Verificateur).collect();
        verifier_accuse(
            enr,
            &AccuseAttendu {
                source_id: &a.source_id,
                a_seq: a.a_seq,
                tete_hash: &a.tete_hash,
                serveur_id: &a.serveur_id,
            },
            &ContexteVerification {
                politiques: &politiques,
                trousseau,
                verificateurs: &verificateurs,
            },
        )
    }

    #[test]
    fn canon_aller_retour_et_schema_ferme() {
        let s = serveur();
        let a = accuse(&s.id);
        let canon = a.canoniser().unwrap();
        assert_eq!(AccuseReception::depuis_canon(&canon).unwrap(), a);
        let texte = String::from_utf8(canon.clone()).unwrap();
        assert!(texte.starts_with(r#"{"a_seq":12,"de_seq":1,"horodatage":"#));
        let mut avec_inconnu = canon::decoder(&canon).unwrap();
        if let ValeurCanonique::Objet(m) = &mut avec_inconnu {
            m.insert("x".to_owned(), ValeurCanonique::Entier(1));
        }
        let octets = canon::encoder(&avec_inconnu).unwrap();
        assert_eq!(
            AccuseReception::depuis_canon(&octets),
            Err(ErreurAccuse::ChampInconnu("x".to_owned()))
        );
    }

    #[test]
    fn regles_de_l_accuse() {
        let s = serveur();
        let mut a = accuse(&s.id);
        a.de_seq = Seq::depuis_lecture(13).unwrap();
        assert!(a.canoniser().is_err(), "plage inversée");
        let mut a = accuse(&s.id);
        a.serveur_id = SourceId::nouveau("P-E01-P01").unwrap();
        assert!(a.canoniser().is_err(), "signataire non serveur");
        let mut a = accuse(&s.id);
        a.source_id = SourceId::nouveau("F-E01-P03").unwrap();
        assert!(a.canoniser().is_err(), "formation : stockage séparé");
    }

    #[test]
    fn accuse_signe_verifie_par_le_poste() {
        let s = serveur();
        let a = accuse(&s.id);
        let enr = sceller(&s, &a);
        assert_eq!(enr.en_tete.type_enr.as_str(), TYPE_ACCUSE);
        assert_eq!(enr.signatures.len(), 2);
        assert_eq!(verifier(&enr, &a, &trousseau(&s)).unwrap(), a);
    }

    #[test]
    fn accuse_falsifie_refuse() {
        let s = serveur();
        let a = accuse(&s.id);
        let enr = sceller(&s, &a);
        let t = trousseau(&s);

        // Canon modifié : hash recalculé différent.
        let mut f = enr.clone();
        let mut autre = a.clone();
        autre.a_seq = Seq::depuis_lecture(13).unwrap();
        f.canon = autre.canoniser().unwrap();
        assert_eq!(verifier(&f, &a, &t), Err(ErreurAccuse::HashIncorrect));

        // Canon et hash recalculés, signatures d'origine : signature invalide.
        f.hash = hash_enregistrement(&f.en_tete, &f.canon).unwrap();
        assert!(matches!(
            verifier(&f, &autre, &t),
            Err(ErreurAccuse::SignatureInvalide { .. })
        ));

        // Octet de signature altéré.
        let mut f = enr.clone();
        f.signatures[0].valeur[10] ^= 1;
        assert!(matches!(
            verifier(&f, &a, &t),
            Err(ErreurAccuse::SignatureInvalide { idx: 0, .. })
        ));

        // Signature classique seule : refusée (ADR 0001).
        let mut f = enr.clone();
        f.signatures.remove(0);
        assert_eq!(
            verifier(&f, &a, &t),
            Err(ErreurAccuse::SignatureManquante(AlgId::ML_DSA_87))
        );

        // Signé par un autre serveur (clés inconnues du poste).
        let imposteur = serveur();
        let enr_imposteur = sceller(&imposteur, &a);
        assert!(matches!(
            verifier(&enr_imposteur, &a, &t),
            Err(ErreurAccuse::CleNonAutorisee { .. })
        ));
    }

    #[test]
    fn accuse_incoherent_avec_le_lot_refuse() {
        let s = serveur();
        let a = accuse(&s.id);
        let enr = sceller(&s, &a);
        let t = trousseau(&s);
        let mut attendu = a.clone();
        attendu.a_seq = Seq::depuis_lecture(11).unwrap();
        assert!(matches!(
            verifier(&enr, &attendu, &t),
            Err(ErreurAccuse::Incoherent(_))
        ));
        let mut attendu = a.clone();
        attendu.tete_hash = Empreinte512::depuis_octets([8; 64]);
        assert!(matches!(
            verifier(&enr, &attendu, &t),
            Err(ErreurAccuse::Incoherent(_))
        ));
        let mut attendu = a.clone();
        attendu.source_id = SourceId::nouveau("P-E01-P04").unwrap();
        assert!(matches!(
            verifier(&enr, &attendu, &t),
            Err(ErreurAccuse::Incoherent(_))
        ));
    }
}
