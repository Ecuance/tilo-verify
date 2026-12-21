// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Jeu de référentiel (catalogue) publié par le serveur : manifeste canonique, racine de Merkle
//! et authentification par le JET `REFERENTIEL_PUBLIE` (schema-catalogue-prix § 6.3, § 6.4,
//! § 8.3 ; décision D-CAT-20 a).
//!
//! - **Manifeste** : liste canonique, triée par `(domaine, objet_id, version)`, des versions du
//!   jeu et de leur `hash_contenu` (SHA-512 du canon de la version). Canon `REF_MANIFESTE`,
//!   `v = 1` : `{"t", "v", "membres": [{"d", "id", "version", "hash"}]}`.
//! - **Racine du jeu** (`jeu_hash`) : arbre de Merkle SHA-512 à séparation de domaine
//!   ([`crate::merkle`], MS § 4.4) des `hash_contenu` dans l'ordre du manifeste.
//! - **Publication** : le serveur scelle dans sa chaîne `SRV-<etab>` un JET `REFERENTIEL_PUBLIE`
//!   doublement signé (ML-DSA-87 + ECDSA P-384, ADR 0001) qui porte `jeu_hash` ; le poste le
//!   vérifie ([`verifier_publication`]) avant tout usage du jeu, puis scelle dans sa propre chaîne
//!   `REFERENTIEL_APPLIQUE` ([`ApplicationJeu`]) qui cite la publication.
//!
//! Aucun nouveau format de signature : l'authenticité repose sur un enregistrement déjà chaîné et
//! doublement signé (D-CAT-20 a). Le contenu des versions (articles, prix, taux…) est propre au
//! logiciel : ce module ne le décode pas, il n'en vérifie que les empreintes.
//!
//! Exigences : LEG-INALT-01, TECH-JET-01, I-CAT-25 (jeu incomplet ou altéré refusé), ADR 0001.

use std::collections::{BTreeMap, BTreeSet};

use crate::auteur::{AuteurAction, auteur_details};
use crate::canon::{self, ErreurCanon, ValeurCanonique};
use crate::chaine::{
    ContexteVerification, EnregistrementScelle, ErreurScellement, RefEnregistrement,
    controler_canon, hash_enregistrement,
};
use crate::domaine::{ErreurCadre, Mode};
use crate::hachage::{Empreinte512, sha512};
use crate::jet::{CodeJet, ErreurJet, EvenementJet};
use crate::merkle;
use crate::numerotation::{NatureSource, Seq, SourceId, TypeEnr};
use crate::signature::{AlgId, ErreurVerification, RoleSignature, message_a_signer};

/// Type du canon de manifeste.
pub const TYPE_MANIFESTE: &str = "REF_MANIFESTE";

/// Version du canon de manifeste.
pub const MANIFESTE_V: i64 = 1;

/// Nombre maximal de bascules futures détaillées dans `REFERENTIEL_PUBLIE` (au-delà : nombre seul,
/// schema-catalogue-prix § 8.3).
pub const BASCULES_DETAILLEES_MAX: usize = 100;

/// Longueur maximale d'un identifiant d'objet dans le manifeste.
pub const OBJET_ID_MAX: usize = 64;

/// Erreurs du jeu de référentiel.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurReferentiel {
    /// Canon illisible ou non canonique.
    #[error("canon : {0}")]
    Canon(#[from] ErreurCanon),
    /// Scellement ou contrôle d'en-tête impossible.
    #[error("scellement : {0}")]
    Scellement(#[from] ErreurScellement),
    /// Cadre de signature impossible.
    #[error("cadre : {0}")]
    Cadre(#[from] ErreurCadre),
    /// Événement JET illisible ou hors catalogue.
    #[error("JET : {0}")]
    Jet(#[from] ErreurJet),
    /// Manifeste mal formé (ordre, doublon, champ).
    #[error("manifeste : {0}")]
    Manifeste(String),
    /// L'enregistrement n'est pas la publication attendue (type, code, source, établissement).
    #[error("publication inattendue : {0}")]
    PublicationInattendue(String),
    /// Champ de `details` invalide.
    #[error("détail {champ} invalide : {raison}")]
    Detail {
        /// Champ.
        champ: &'static str,
        /// Raison.
        raison: String,
    },
    /// Hash recalculé différent du hash déclaré (INV-INALT-01).
    #[error("hash de la publication incorrect")]
    HashIncorrect,
    /// Politique déclarée inconnue ou paramètres non admis.
    #[error("politique de la publication : {0}")]
    Politique(String),
    /// Signature refusée, clé non autorisée ou algorithme exigé manquant (ADR 0001).
    #[error("signature de la publication : {0}")]
    Signature(String),
    /// Racine de Merkle recalculée différente de `jeu_hash`.
    #[error("racine du jeu {calculee} différente de la racine publiée {publiee}")]
    RacineDifferente {
        /// Racine recalculée (hexadécimal, 16 premiers caractères).
        calculee: String,
        /// Racine publiée (hexadécimal, 16 premiers caractères).
        publiee: String,
    },
    /// Version annoncée par le manifeste absente ou d'empreinte différente.
    #[error("version {domaine}/{objet_id} v{version} : {raison}")]
    Version {
        /// Domaine.
        domaine: String,
        /// Objet.
        objet_id: String,
        /// Version.
        version: u32,
        /// Raison (absente, empreinte différente, en trop).
        raison: String,
    },
}

fn detail(champ: &'static str, raison: impl Into<String>) -> ErreurReferentiel {
    ErreurReferentiel::Detail {
        champ,
        raison: raison.into(),
    }
}

fn court(h: &Empreinte512) -> String {
    h.en_hex().chars().take(16).collect()
}

/// Membre d'un jeu : clé de version et empreinte de son contenu canonique.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MembreJeu {
    /// Domaine (`ARTICLE`, `PRIX`, `TAUX_TVA`…), `[A-Z][A-Z0-9_]{0,31}`.
    pub domaine: String,
    /// Identifiant de l'objet (1 à 64 caractères ASCII imprimables, sans espace).
    pub objet_id: String,
    /// Numéro de version (≥ 1).
    pub version: u32,
    /// SHA-512 du canon de la version.
    pub hash_contenu: Empreinte512,
}

impl MembreJeu {
    /// Membre d'une version dont on connaît le canon (`hash_contenu = SHA-512(canon)`).
    #[must_use]
    pub fn depuis_canon(domaine: &str, objet_id: &str, version: u32, canon: &[u8]) -> Self {
        MembreJeu {
            domaine: domaine.to_owned(),
            objet_id: objet_id.to_owned(),
            version,
            hash_contenu: sha512(canon),
        }
    }

    /// Clé de tri et d'unicité.
    #[must_use]
    pub fn cle(&self) -> (&str, &str, u32) {
        (&self.domaine, &self.objet_id, self.version)
    }

    fn controler(&self) -> Result<(), ErreurReferentiel> {
        let mut octets = self.domaine.bytes();
        let domaine_ok = (1..=32).contains(&self.domaine.len())
            && octets.next().is_some_and(|b| b.is_ascii_uppercase())
            && octets.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        let objet_ok = (1..=OBJET_ID_MAX).contains(&self.objet_id.len())
            && self.objet_id.bytes().all(|b| b.is_ascii_graphic());
        if !domaine_ok || !objet_ok || self.version == 0 {
            return Err(ErreurReferentiel::Manifeste(format!(
                "membre {}/{} v{} mal formé",
                self.domaine, self.objet_id, self.version
            )));
        }
        Ok(())
    }
}

fn controler_ordre(membres: &[MembreJeu]) -> Result<(), ErreurReferentiel> {
    for m in membres {
        m.controler()?;
    }
    for paire in membres.windows(2) {
        if let [a, b] = paire
            && a.cle() >= b.cle()
        {
            return Err(ErreurReferentiel::Manifeste(format!(
                "ordre ou unicité violé entre {}/{} v{} et {}/{} v{}",
                a.domaine, a.objet_id, a.version, b.domaine, b.objet_id, b.version
            )));
        }
    }
    Ok(())
}

/// Trie les membres dans l'ordre normatif du manifeste.
pub fn trier(membres: &mut [MembreJeu]) {
    membres.sort();
}

/// Encode le manifeste canonique ; les membres doivent être triés et uniques.
pub fn encoder_manifeste(membres: &[MembreJeu]) -> Result<Vec<u8>, ErreurReferentiel> {
    controler_ordre(membres)?;
    let liste = membres
        .iter()
        .map(|m| {
            ValeurCanonique::objet([
                ("d", ValeurCanonique::chaine(&m.domaine)),
                ("id", ValeurCanonique::chaine(&m.objet_id)),
                ("version", ValeurCanonique::Entier(i64::from(m.version))),
                ("hash", ValeurCanonique::chaine(&m.hash_contenu.en_hex())),
            ])
        })
        .collect();
    Ok(canon::encoder(&ValeurCanonique::objet([
        ("t", ValeurCanonique::chaine(TYPE_MANIFESTE)),
        ("v", ValeurCanonique::Entier(MANIFESTE_V)),
        ("membres", ValeurCanonique::Tableau(liste)),
    ]))?)
}

fn champs_exacts(
    objet: &BTreeMap<String, ValeurCanonique>,
    attendus: &[&str],
    contexte: &str,
) -> Result<(), ErreurReferentiel> {
    let cles: BTreeSet<&str> = objet.keys().map(String::as_str).collect();
    let attendus: BTreeSet<&str> = attendus.iter().copied().collect();
    if cles == attendus {
        Ok(())
    } else {
        Err(ErreurReferentiel::Manifeste(format!(
            "{contexte} : champs {cles:?} au lieu de {attendus:?}"
        )))
    }
}

/// Décode un manifeste (strict : schéma fermé, ordre et unicité, ré-encodage identique).
pub fn decoder_manifeste(octets: &[u8]) -> Result<Vec<MembreJeu>, ErreurReferentiel> {
    let valeur = canon::decoder(octets)?;
    let racine = valeur
        .en_objet()
        .ok_or_else(|| ErreurReferentiel::Manifeste("objet attendu".to_owned()))?;
    champs_exacts(racine, &["t", "v", "membres"], "manifeste")?;
    if racine.get("t").and_then(ValeurCanonique::en_chaine) != Some(TYPE_MANIFESTE)
        || racine.get("v").and_then(ValeurCanonique::en_entier) != Some(MANIFESTE_V)
    {
        return Err(ErreurReferentiel::Manifeste(
            "type ou version de canon inattendu".to_owned(),
        ));
    }
    let Some(ValeurCanonique::Tableau(liste)) = racine.get("membres") else {
        return Err(ErreurReferentiel::Manifeste(
            "membres : tableau attendu".to_owned(),
        ));
    };
    let mut membres = Vec::with_capacity(liste.len());
    for element in liste {
        let m = element
            .en_objet()
            .ok_or_else(|| ErreurReferentiel::Manifeste("membre : objet attendu".to_owned()))?;
        champs_exacts(m, &["d", "id", "version", "hash"], "membre")?;
        let texte = |cle: &str| {
            m.get(cle)
                .and_then(ValeurCanonique::en_chaine)
                .map(str::to_owned)
                .ok_or_else(|| ErreurReferentiel::Manifeste(format!("{cle} : chaîne attendue")))
        };
        let version = m
            .get("version")
            .and_then(ValeurCanonique::en_entier)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| ErreurReferentiel::Manifeste("version : entier attendu".to_owned()))?;
        let hash = Empreinte512::depuis_hex(&texte("hash")?)
            .map_err(|e| ErreurReferentiel::Manifeste(format!("hash : {e}")))?;
        membres.push(MembreJeu {
            domaine: texte("d")?,
            objet_id: texte("id")?,
            version,
            hash_contenu: hash,
        });
    }
    if encoder_manifeste(&membres)? != octets {
        return Err(ErreurReferentiel::Manifeste(
            "encodage non canonique".to_owned(),
        ));
    }
    Ok(membres)
}

/// Racine du jeu (`jeu_hash`) : Merkle SHA-512 des `hash_contenu`, dans l'ordre du manifeste.
#[must_use]
pub fn racine_jeu(membres: &[MembreJeu]) -> Empreinte512 {
    let hashes: Vec<Empreinte512> = membres.iter().map(|m| m.hash_contenu).collect();
    merkle::racine(Mode::Reel, &hashes)
}

/// Vérifie qu'un ensemble de versions reçues (clé → canon) correspond **exactement** au
/// manifeste : chaque membre présent, `SHA-512(canon) = hash_contenu`, aucune version en trop,
/// et racine recalculée égale à `jeu_hash` (schema-catalogue-prix § 6.4 étapes 5 c et 5 d).
pub fn verifier_jeu(
    membres: &[MembreJeu],
    versions: &BTreeMap<(String, String, u32), Vec<u8>>,
    jeu_hash: &Empreinte512,
) -> Result<(), ErreurReferentiel> {
    controler_ordre(membres)?;
    let racine = racine_jeu(membres);
    if racine != *jeu_hash {
        return Err(ErreurReferentiel::RacineDifferente {
            calculee: court(&racine),
            publiee: court(jeu_hash),
        });
    }
    for m in membres {
        let cle = (m.domaine.clone(), m.objet_id.clone(), m.version);
        let erreur = |raison: &str| ErreurReferentiel::Version {
            domaine: m.domaine.clone(),
            objet_id: m.objet_id.clone(),
            version: m.version,
            raison: raison.to_owned(),
        };
        let canon = versions.get(&cle).ok_or_else(|| erreur("absente"))?;
        if sha512(canon) != m.hash_contenu {
            return Err(erreur("empreinte différente du manifeste"));
        }
    }
    if versions.len() != membres.len() {
        return Err(ErreurReferentiel::Manifeste(format!(
            "{} versions reçues pour {} membres",
            versions.len(),
            membres.len()
        )));
    }
    Ok(())
}

/// Bascule programmée annoncée par une publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bascule {
    /// Domaine.
    pub domaine: String,
    /// Objet.
    pub objet_id: String,
    /// Version.
    pub version: u32,
    /// Effet : date `AAAA-MM-JJ` ou instant RFC 3339.
    pub effet: String,
}

/// Contenu (`details`) d'un JET `REFERENTIEL_PUBLIE` (schema-catalogue-prix § 8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationJeu {
    /// Périmètre (`POSTE` ou `SITE`).
    pub perimetre: String,
    /// Code de l'établissement (segment `<etab>` des sources).
    pub etablissement: String,
    /// Racine du jeu.
    pub jeu_hash: Empreinte512,
    /// Jeu publié précédemment pour ce périmètre et cet établissement.
    pub jeu_precedent: Option<Empreinte512>,
    /// Nombre de versions du jeu.
    pub nb_versions: u64,
    /// Versions absentes du jeu précédent.
    pub nb_nouvelles: u64,
    /// Bascules futures (au plus [`BASCULES_DETAILLEES_MAX`]).
    pub bascules_futures: Vec<Bascule>,
    /// Nombre total de bascules futures.
    pub bascules_futures_nb: u64,
    /// Version logicielle minimale du poste.
    pub version_logicielle_min: Option<String>,
    /// Auteur de la publication (LEG-INALT-02) ; `None` seulement pour les publications
    /// antérieures à son introduction, qui restent vérifiables.
    pub auteur: Option<AuteurAction>,
}

fn entier(n: u64) -> Result<ValeurCanonique, ErreurReferentiel> {
    i64::try_from(n)
        .map(ValeurCanonique::Entier)
        .map_err(|_| detail("entier", "hors plage"))
}

impl PublicationJeu {
    /// Détails canoniques de l'événement.
    pub fn details(&self) -> Result<Vec<(&'static str, ValeurCanonique)>, ErreurReferentiel> {
        if !matches!(self.perimetre.as_str(), "POSTE" | "SITE") {
            return Err(detail("perimetre", "POSTE ou SITE attendu"));
        }
        if self.bascules_futures.len() > BASCULES_DETAILLEES_MAX {
            return Err(detail("bascules_futures", "trop de bascules détaillées"));
        }
        let bascules = self
            .bascules_futures
            .iter()
            .map(|b| {
                ValeurCanonique::objet([
                    ("domaine", ValeurCanonique::chaine(&b.domaine)),
                    ("id", ValeurCanonique::chaine(&b.objet_id)),
                    ("version", ValeurCanonique::Entier(i64::from(b.version))),
                    ("effet", ValeurCanonique::chaine(&b.effet)),
                ])
            })
            .collect();
        let mut d = vec![
            ("perimetre", ValeurCanonique::chaine(&self.perimetre)),
            (
                "etablissement",
                ValeurCanonique::chaine(&self.etablissement),
            ),
            ("jeu_hash", ValeurCanonique::chaine(&self.jeu_hash.en_hex())),
            ("nb_versions", entier(self.nb_versions)?),
            ("nb_nouvelles", entier(self.nb_nouvelles)?),
            ("bascules_futures", ValeurCanonique::Tableau(bascules)),
            ("bascules_futures_nb", entier(self.bascules_futures_nb)?),
        ];
        if let Some(p) = &self.jeu_precedent {
            d.push(("jeu_precedent", ValeurCanonique::chaine(&p.en_hex())));
        }
        if let Some(v) = &self.version_logicielle_min {
            d.push(("version_logicielle_min", ValeurCanonique::chaine(v)));
        }
        if let Some(a) = &self.auteur {
            a.valider().map_err(|e| detail("auteur", e.to_string()))?;
            d.push(("auteur", a.en_valeur()));
        }
        Ok(d)
    }

    /// Relit les détails d'un événement `REFERENTIEL_PUBLIE`.
    pub fn depuis_evenement(ev: &EvenementJet) -> Result<Self, ErreurReferentiel> {
        if ev.code != CodeJet::ReferentielPublie {
            return Err(ErreurReferentiel::PublicationInattendue(format!(
                "code {} au lieu de REFERENTIEL_PUBLIE",
                ev.code.nom()
            )));
        }
        let d = &ev.details;
        let texte = |cle: &'static str| {
            d.get(cle)
                .and_then(ValeurCanonique::en_chaine)
                .map(str::to_owned)
                .ok_or_else(|| detail(cle, "chaîne attendue"))
        };
        let nombre = |cle: &'static str| {
            d.get(cle)
                .and_then(ValeurCanonique::en_entier)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| detail(cle, "entier positif attendu"))
        };
        let hash = |cle: &'static str, t: &str| {
            Empreinte512::depuis_hex(t).map_err(|e| detail(cle, e.to_string()))
        };
        let Some(ValeurCanonique::Tableau(liste)) = d.get("bascules_futures") else {
            return Err(detail("bascules_futures", "tableau attendu"));
        };
        let mut bascules = Vec::with_capacity(liste.len());
        for b in liste {
            let o = b
                .en_objet()
                .ok_or_else(|| detail("bascules_futures", "objet attendu"))?;
            let t = |cle: &str| {
                o.get(cle)
                    .and_then(ValeurCanonique::en_chaine)
                    .map(str::to_owned)
                    .ok_or_else(|| detail("bascules_futures", format!("{cle} manquant")))
            };
            bascules.push(Bascule {
                domaine: t("domaine")?,
                objet_id: t("id")?,
                version: o
                    .get("version")
                    .and_then(ValeurCanonique::en_entier)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| detail("bascules_futures", "version manquante"))?,
                effet: t("effet")?,
            });
        }
        Ok(PublicationJeu {
            perimetre: texte("perimetre")?,
            etablissement: texte("etablissement")?,
            jeu_hash: hash("jeu_hash", &texte("jeu_hash")?)?,
            jeu_precedent: match d.get("jeu_precedent") {
                Some(_) => Some(hash("jeu_precedent", &texte("jeu_precedent")?)?),
                None => None,
            },
            nb_versions: nombre("nb_versions")?,
            nb_nouvelles: nombre("nb_nouvelles")?,
            bascules_futures: bascules,
            bascules_futures_nb: nombre("bascules_futures_nb")?,
            version_logicielle_min: match d.get("version_logicielle_min") {
                Some(_) => Some(texte("version_logicielle_min")?),
                None => None,
            },
            auteur: auteur_details(d).map_err(|e| detail("auteur", e.to_string()))?,
        })
    }
}

/// Source serveur attendue pour la publication d'un établissement : `SRV-<etab>`.
pub fn source_publication(etablissement: &str) -> Result<SourceId, ErreurReferentiel> {
    SourceId::nouveau(&format!("SRV-{etablissement}"))
        .map_err(|e| detail("etablissement", e.to_string()))
}

/// Vérifie une publication reçue (schema-catalogue-prix § 6.4 étape 5 a) : enregistrement JET de
/// la chaîne `SRV-<etablissement>`, hash recalculé, canon conforme, événement
/// `REFERENTIEL_PUBLIE` valide au catalogue, établissement et périmètre attendus, et **double
/// signature** vérifiée par tous les vérificateurs fournis (clés du trousseau restreintes à la
/// source serveur, algorithmes exigés par la politique). Rend l'événement et ses détails.
pub fn verifier_publication(
    enregistrement: &EnregistrementScelle,
    etablissement: &str,
    perimetre: &str,
    contexte: &ContexteVerification<'_>,
) -> Result<(EvenementJet, PublicationJeu), ErreurReferentiel> {
    let h = &enregistrement.en_tete;
    let attendue = source_publication(etablissement)?;
    if h.type_enr != TypeEnr::JET {
        return Err(ErreurReferentiel::PublicationInattendue(format!(
            "type {} au lieu de JET",
            h.type_enr.as_str()
        )));
    }
    if h.source_id != attendue || h.source_id.nature() != NatureSource::ServeurEtablissement {
        return Err(ErreurReferentiel::PublicationInattendue(format!(
            "chaîne {} au lieu de {attendue}",
            h.source_id
        )));
    }
    let politique = contexte
        .politiques
        .obtenir(&h.politique_id)
        .ok_or_else(|| ErreurReferentiel::Politique(h.politique_id.as_str().to_owned()))?;
    if !h.hash_alg.est_pris_en_charge()
        || !politique.admet_hash(h.hash_alg)
        || !politique.admet_canon(h.canon_v)
        || politique.ecole()
    {
        return Err(ErreurReferentiel::Politique(
            "hash_alg ou canon_v non admis".to_owned(),
        ));
    }
    let hash = hash_enregistrement(h, &enregistrement.canon)?;
    if hash != enregistrement.hash {
        return Err(ErreurReferentiel::HashIncorrect);
    }
    controler_canon(h.canon_v, &h.type_enr, &enregistrement.canon)?;
    let ev = EvenementJet::depuis_canon(&enregistrement.canon)?;
    ev.valider()?;
    if ev.source_id != h.source_id {
        return Err(ErreurReferentiel::PublicationInattendue(
            "source de l'événement différente de l'en-tête".to_owned(),
        ));
    }
    let publication = PublicationJeu::depuis_evenement(&ev)?;
    if publication.etablissement != etablissement || publication.perimetre != perimetre {
        return Err(ErreurReferentiel::PublicationInattendue(format!(
            "jeu {} / {} au lieu de {etablissement} / {perimetre}",
            publication.etablissement, publication.perimetre
        )));
    }
    let mut couverts: BTreeSet<AlgId> = BTreeSet::new();
    for (idx, signature) in enregistrement.signatures.iter().enumerate() {
        let alg = signature.alg_id;
        if !alg.est_pris_en_charge() || !politique.accepte(alg) {
            return Err(ErreurReferentiel::Signature(format!(
                "signature {idx} : algorithme {alg} non accepté"
            )));
        }
        let cle = contexte
            .trousseau
            .obtenir(&signature.key_id)
            .filter(|c| c.autorise(alg, &h.source_id))
            .ok_or_else(|| {
                ErreurReferentiel::Signature(format!(
                    "signature {idx} : clé {} inconnue ou non autorisée",
                    signature.key_id.court()
                ))
            })?;
        let tbs = message_a_signer(
            h.source_id.mode(),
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
                .map_err(|e: ErreurVerification| {
                    ErreurReferentiel::Signature(format!("signature {idx} : {e}"))
                })?;
            verifie = true;
        }
        if !verifie {
            return Err(ErreurReferentiel::Signature(format!(
                "aucun vérificateur pour {alg}"
            )));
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
        return Err(ErreurReferentiel::Signature(format!(
            "signature exigée manquante : {manquant}"
        )));
    }
    Ok((ev, publication))
}

/// Contenu (`details`) d'un JET `REFERENTIEL_APPLIQUE` scellé par le poste (schema-catalogue-prix
/// § 6.4 étape 6, § 8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationJeu {
    /// Racine du jeu appliqué.
    pub hash_jeu: Empreinte512,
    /// Nombre de versions.
    pub nb_versions: u64,
    /// Jeu appliqué précédemment par ce poste.
    pub jeu_precedent: Option<Empreinte512>,
    /// Publication (`REFERENTIEL_PUBLIE` du serveur) qui authentifie le jeu.
    pub publication_ref: RefEnregistrement,
    /// Nombre de bascules futures annoncées.
    pub bascules_futures_nb: u64,
}

impl ApplicationJeu {
    /// Détails canoniques de l'événement.
    pub fn details(&self) -> Result<Vec<(&'static str, ValeurCanonique)>, ErreurReferentiel> {
        let mut d = vec![
            ("hash_jeu", ValeurCanonique::chaine(&self.hash_jeu.en_hex())),
            ("nb_versions", entier(self.nb_versions)?),
            (
                "publication_ref",
                ValeurCanonique::objet([
                    (
                        "source_id",
                        ValeurCanonique::chaine(self.publication_ref.source_id.as_str()),
                    ),
                    ("seq", entier(self.publication_ref.seq.get())?),
                    (
                        "hash",
                        ValeurCanonique::chaine(&self.publication_ref.hash.en_hex()),
                    ),
                ]),
            ),
            ("bascules_futures_nb", entier(self.bascules_futures_nb)?),
        ];
        if let Some(p) = &self.jeu_precedent {
            d.push(("jeu_precedent", ValeurCanonique::chaine(&p.en_hex())));
        }
        Ok(d)
    }

    /// Relit les détails d'un événement `REFERENTIEL_APPLIQUE` (forme complète, avec
    /// `publication_ref`).
    pub fn depuis_evenement(ev: &EvenementJet) -> Result<Self, ErreurReferentiel> {
        if ev.code != CodeJet::ReferentielApplique {
            return Err(ErreurReferentiel::PublicationInattendue(format!(
                "code {} au lieu de REFERENTIEL_APPLIQUE",
                ev.code.nom()
            )));
        }
        let d = &ev.details;
        let hash = |cle: &'static str, v: Option<&ValeurCanonique>| {
            v.and_then(ValeurCanonique::en_chaine)
                .ok_or_else(|| detail(cle, "chaîne attendue"))
                .and_then(|t| Empreinte512::depuis_hex(t).map_err(|e| detail(cle, e.to_string())))
        };
        let nombre = |cle: &'static str, v: Option<&ValeurCanonique>| {
            v.and_then(ValeurCanonique::en_entier)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| detail(cle, "entier positif attendu"))
        };
        let pref = d
            .get("publication_ref")
            .and_then(ValeurCanonique::en_objet)
            .ok_or_else(|| detail("publication_ref", "objet attendu"))?;
        let source = pref
            .get("source_id")
            .and_then(ValeurCanonique::en_chaine)
            .ok_or_else(|| detail("publication_ref", "source_id attendu"))
            .and_then(|s| {
                SourceId::nouveau(s).map_err(|e| detail("publication_ref", e.to_string()))
            })?;
        let seq = Seq::depuis_lecture(nombre("publication_ref", pref.get("seq"))?)
            .map_err(|e| detail("publication_ref", e.to_string()))?;
        Ok(ApplicationJeu {
            hash_jeu: hash("hash_jeu", d.get("hash_jeu"))?,
            nb_versions: nombre("nb_versions", d.get("nb_versions"))?,
            jeu_precedent: match d.get("jeu_precedent") {
                Some(v) => Some(hash("jeu_precedent", Some(v))?),
                None => None,
            },
            publication_ref: RefEnregistrement {
                source_id: source,
                seq,
                hash: hash("publication_ref", pref.get("hash"))?,
            },
            bascules_futures_nb: nombre("bascules_futures_nb", d.get("bascules_futures_nb"))?,
        })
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

    fn membres() -> Vec<MembreJeu> {
        let mut m = vec![
            MembreJeu::depuis_canon("PRIX", "b", 2, b"prix b v2"),
            MembreJeu::depuis_canon("ARTICLE", "a", 1, b"article a v1"),
            MembreJeu::depuis_canon("PRIX", "b", 1, b"prix b v1"),
        ];
        trier(&mut m);
        m
    }

    #[test]
    fn manifeste_aller_retour_strict() {
        let m = membres();
        let octets = encoder_manifeste(&m).unwrap();
        assert_eq!(decoder_manifeste(&octets).unwrap(), m);
        // Désordre refusé.
        let mut desordre = m.clone();
        desordre.swap(0, 2);
        assert!(encoder_manifeste(&desordre).is_err());
        // Doublon refusé.
        let mut doublon = m.clone();
        doublon.push(m[2].clone());
        assert!(encoder_manifeste(&doublon).is_err());
    }

    #[test]
    fn jeu_complet_et_altere() {
        let m = membres();
        let racine = racine_jeu(&m);
        let mut versions: BTreeMap<(String, String, u32), Vec<u8>> = [
            (("ARTICLE", "a", 1), b"article a v1".to_vec()),
            (("PRIX", "b", 1), b"prix b v1".to_vec()),
            (("PRIX", "b", 2), b"prix b v2".to_vec()),
        ]
        .into_iter()
        .map(|((d, i, v), c)| ((d.to_owned(), i.to_owned(), v), c))
        .collect();
        verifier_jeu(&m, &versions, &racine).unwrap();
        // Racine différente.
        let autre = racine_jeu(&m[..2]);
        assert!(matches!(
            verifier_jeu(&m, &versions, &autre),
            Err(ErreurReferentiel::RacineDifferente { .. })
        ));
        // Version altérée.
        versions.insert(
            ("PRIX".to_owned(), "b".to_owned(), 2),
            b"prix b v2 !".to_vec(),
        );
        assert!(matches!(
            verifier_jeu(&m, &versions, &racine),
            Err(ErreurReferentiel::Version { .. })
        ));
        // Version manquante.
        versions.remove(&("PRIX".to_owned(), "b".to_owned(), 2));
        assert!(verifier_jeu(&m, &versions, &racine).is_err());
    }
}
