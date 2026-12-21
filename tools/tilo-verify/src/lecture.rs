// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Lecture du format d'export MVP de `tilo-verify` (README, « Format d'entrée »).
//!
//! Les fichiers `enregistrements*.jsonl` et `signatures*.jsonl` suivent `archivage.md` § 5.4 ;
//! `sources.json`, `trousseau.json` et les politiques `politiques/*.json` sont des formats
//! **minimaux propres à l'outil** (`TILO-VERIFY-*/1`), en attendant la lecture du manifeste, de
//! `pki/` et des politiques signées de l'archive (écart signalé dans le README).
//!
//! Principe : une erreur de **forme** (JSON illisible, champ manquant, identifiant mal formé) est
//! une erreur de lecture (code de sortie 2) ; une erreur de **fond** (hash, chaînage, signature…)
//! est une anomalie rapportée par la vérification (code de sortie 1). L'ordre des lignes est
//! conservé tel quel : il n'est jamais trié, pour qu'un réordonnancement reste détectable
//! (INV-INALT-03).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::value::RawValue;
use tilo_fiscal::chaine::{
    EnTete, EnregistrementScelle, EtatChaine, ParametresGenese, TeteAttendue, genese,
};
use tilo_fiscal::export::{FORMAT_ANCRE, JeuExporte};
use tilo_fiscal::hachage::{AlgoHachage, Empreinte512};
use tilo_fiscal::numerotation::{NumDoc, PolitiqueId, Seq, Siren, SourceId, TypeEnr};
use tilo_fiscal::politique::{PolitiqueVerification, RegistrePolitiques};
use tilo_fiscal::signature::{AlgId, KeyId, RoleSignature, SignatureEnregistrement};
use tilo_fiscal::trousseau::{CleVerification, Trousseau};

/// Identifiant de format du fichier des sources.
pub const FORMAT_SOURCES: &str = "TILO-VERIFY-SOURCES/1";
/// Identifiant de format du trousseau de clés publiques.
pub const FORMAT_TROUSSEAU: &str = "TILO-VERIFY-TROUSSEAU/1";
/// Identifiant de format d'un fichier de politique.
pub const FORMAT_POLITIQUE: &str = "TILO-VERIFY-POLITIQUE/1";

/// Erreur de lecture ou d'usage. Le code de sortie dépend de la nature de l'erreur
/// ([`ErreurLecture::code_sortie`], archivage.md § 14.4).
#[derive(Debug, thiserror::Error)]
pub enum ErreurLecture {
    /// Fichier ou répertoire illisible.
    #[error("{chemin} : lecture impossible : {erreur}")]
    Io {
        /// Chemin concerné.
        chemin: String,
        /// Erreur système.
        erreur: std::io::Error,
    },
    /// Ligne JSONL mal formée.
    #[error("{chemin}, ligne {ligne} : {detail}")]
    Ligne {
        /// Fichier.
        chemin: String,
        /// Numéro de ligne (1 = première).
        ligne: usize,
        /// Détail.
        detail: String,
    },
    /// Fichier JSON mal formé ou incohérent.
    #[error("{chemin} : {detail}")]
    Fichier {
        /// Fichier.
        chemin: String,
        /// Détail.
        detail: String,
    },
    /// Arguments invalides ou incohérents (code 64).
    #[error("{0}")]
    Usage(String),
    /// Entrée manquante : fichier ou répertoire absent, tête exigée absente (code 2).
    #[error("{0}")]
    Incomplet(String),
    /// Conteneur ou document d'archive corrompu ou falsifié (code 1).
    #[error("{0}")]
    Integrite(String),
    /// Format ou version non pris en charge par cette version de l'outil (code 4).
    #[error("{chemin} : format non pris en charge : {detail}")]
    FormatNonPrisEnCharge {
        /// Fichier.
        chemin: String,
        /// Détail.
        detail: String,
    },
}

impl ErreurLecture {
    /// Code de sortie (archivage.md § 14.4) : 1 pour une ligne de données illisible (corruption
    /// d'un fichier d'enregistrements ou de signatures), 2 pour une entrée absente ou un fichier
    /// de déclaration illisible, 4 pour un format non pris en charge, 64 pour un argument invalide.
    #[must_use]
    pub const fn code_sortie(&self) -> u8 {
        match self {
            ErreurLecture::Ligne { .. } | ErreurLecture::Integrite(_) => 1,
            ErreurLecture::Io { .. }
            | ErreurLecture::Fichier { .. }
            | ErreurLecture::Incomplet(_) => 2,
            ErreurLecture::FormatNonPrisEnCharge { .. } => 4,
            ErreurLecture::Usage(_) => 64,
        }
    }
}

/// Position d'un enregistrement dans l'export (pour localiser les anomalies).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Position {
    /// Fichier, tel que donné à l'outil.
    pub fichier: String,
    /// Numéro de ligne (1 = première).
    pub ligne: usize,
}

/// Enregistrements d'une source, dans l'ordre de lecture, avec leur position.
#[derive(Debug, Clone, Default)]
pub struct ChaineLue {
    /// Enregistrements scellés (signatures rattachées).
    pub enregistrements: Vec<EnregistrementScelle>,
    /// Position de chaque enregistrement (même indice).
    pub positions: Vec<Position>,
}

/// Point de départ déclaré d'une source.
#[derive(Debug, Clone)]
pub struct SourceDeclaree {
    /// État de départ (genèse ou reprise).
    pub depart: EtatChaine,
    /// Position de reprise (`None` : depuis la genèse).
    pub reprise_seq: Option<u64>,
    /// Tête attendue déclarée dans `sources.json`.
    pub tete_attendue: Option<TeteAttendue>,
    /// Genèse déclarée différente de la genèse recalculée depuis ses paramètres :
    /// `(déclarée, recalculée)`.
    pub genese_incoherente: Option<(Empreinte512, Empreinte512)>,
}

/// Signature dont l'enregistrement `(source_id, seq)` est absent de l'export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureOrpheline {
    /// Source déclarée par la signature.
    pub source_id: String,
    /// Position déclarée par la signature.
    pub seq: u64,
    /// Rang de la signature.
    pub idx: usize,
    /// Ligne du fichier de signatures.
    pub position: Position,
}

/// Pièces isolées (enregistrements d'autres chaînes cités par l'export), avec leur position.
#[derive(Debug, Clone, Default)]
pub struct PiecesLues {
    /// Enregistrements (signatures rattachées).
    pub enregistrements: Vec<EnregistrementScelle>,
    /// Position de chaque pièce (même indice).
    pub positions: Vec<Position>,
}

/// Export entièrement lu, prêt à vérifier.
#[derive(Debug)]
pub struct Export {
    /// Sources déclarées.
    pub sources: BTreeMap<SourceId, SourceDeclaree>,
    /// Enregistrements par source.
    pub chaines: BTreeMap<SourceId, ChaineLue>,
    /// Signatures sans enregistrement.
    pub signatures_orphelines: Vec<SignatureOrpheline>,
    /// Clés publiques.
    pub trousseau: Trousseau,
    /// Nombre de clés lues.
    pub nb_cles: usize,
    /// Politiques connues.
    pub politiques: RegistrePolitiques,
    /// Identifiants des politiques connues (pour le rapport).
    pub ids_politiques: Vec<String>,
    /// Identifiants des clés du trousseau (recoupement avec l'ancre).
    pub key_ids: Vec<KeyId>,
    /// Pièces isolées.
    pub pieces: PiecesLues,
    /// Jeux de référentiel.
    pub jeux: Vec<JeuExporte>,
    /// Ancre de confiance externe (empreintes de clés connues hors export), si fournie.
    pub ancre: Option<BTreeSet<KeyId>>,
    /// Manifeste de l'export, s'il est présent.
    pub manifeste: Option<ManifesteLu>,
}

/// Contenus déjà en mémoire, par chemin (fichiers extraits d'une archive ZIP) : un chemin présent
/// ici n'est pas lu sur le disque.
pub type Memoire = BTreeMap<PathBuf, Vec<u8>>;

/// Fichiers à lire.
#[derive(Debug, Clone, Default)]
pub struct Fichiers {
    /// Contenus en mémoire (archive), prioritaires sur le disque.
    pub memoire: Memoire,
    /// Fichiers d'enregistrements, dans l'ordre de lecture.
    pub enregistrements: Vec<PathBuf>,
    /// Fichiers de signatures.
    pub signatures: Vec<PathBuf>,
    /// Trousseau de clés publiques.
    pub trousseau: Option<PathBuf>,
    /// Déclaration des sources.
    pub sources: Option<PathBuf>,
    /// Politiques supplémentaires.
    pub politiques: Vec<PathBuf>,
    /// Inclure les politiques intégrées (`POL-FR-2027-1`, `POL-FR-ECOLE-2027-1`).
    pub politiques_integrees: bool,
    /// Pièces isolées (`donnees/pieces*.jsonl`), facultatives.
    pub pieces: Vec<PathBuf>,
    /// Signatures des pièces (`donnees/pieces-signatures*.jsonl`).
    pub pieces_signatures: Vec<PathBuf>,
    /// Jeux de référentiel (`referentiel/jeux*.jsonl`), facultatifs.
    pub jeux: Vec<PathBuf>,
    /// Ancre de confiance externe (`TILO-VERIFY-ANCRE/1`), fournie hors export.
    pub ancre: Option<PathBuf>,
    /// Manifeste de l'export (`manifeste.json`, `TILO-VERIFY-MANIFESTE/1`), facultatif.
    pub manifeste: Option<PathBuf>,
    /// Répertoire de l'export (base des chemins relatifs du manifeste).
    pub racine: Option<PathBuf>,
}

/// Manifeste d'un export, recoupé avec les fichiers lus (F-FIS-13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifesteLu {
    /// SHA-512 du fichier `manifeste.json` : c'est l'empreinte inscrite dans l'enregistrement
    /// fiscal `EXPORT` qui atteste l'export (visible dans les exports suivants).
    pub sha512: Empreinte512,
    /// Fichiers listés.
    pub nb_fichiers: usize,
    /// Écarts : fichier absent ou différent, fichier lu non couvert, manifeste illisible.
    pub divergences: Vec<String>,
}

fn affichage(chemin: &Path) -> String {
    chemin.to_string_lossy().into_owned()
}

fn io(chemin: &Path, erreur: std::io::Error) -> ErreurLecture {
    ErreurLecture::Io {
        chemin: affichage(chemin),
        erreur,
    }
}

fn fichier(chemin: &Path, detail: impl Into<String>) -> ErreurLecture {
    ErreurLecture::Fichier {
        chemin: affichage(chemin),
        detail: detail.into(),
    }
}

/// Fichiers d'un répertoire dont le nom commence par `prefixe` et finit par `suffixe`, triés par
/// nom (découpage `enregistrements-0001.jsonl`, `-0002`… : archivage.md § 5.4).
fn lister(repertoire: &Path, prefixe: &str, suffixe: &str) -> Result<Vec<PathBuf>, ErreurLecture> {
    if !repertoire.is_dir() {
        return Ok(Vec::new());
    }
    let mut trouves = Vec::new();
    for entree in fs::read_dir(repertoire).map_err(|e| io(repertoire, e))? {
        let entree = entree.map_err(|e| io(repertoire, e))?;
        let nom = entree.file_name().to_string_lossy().into_owned();
        if nom.starts_with(prefixe) && nom.ends_with(suffixe) && entree.path().is_file() {
            trouves.push(entree.path());
        }
    }
    trouves.sort();
    Ok(trouves)
}

impl Fichiers {
    /// Fichiers attendus dans un répertoire d'export (README, « Format d'entrée ») :
    /// `sources.json`, `trousseau.json`, `donnees/enregistrements*.jsonl`,
    /// `donnees/signatures*.jsonl`, `politiques/*.json`.
    pub fn depuis_repertoire(repertoire: &Path) -> Result<Self, ErreurLecture> {
        if !repertoire.is_dir() {
            return Err(ErreurLecture::Incomplet(format!(
                "{} n'est pas un répertoire lisible",
                affichage(repertoire)
            )));
        }
        let donnees = repertoire.join("donnees");
        let existe = |nom: &str| {
            let chemin = repertoire.join(nom);
            chemin.is_file().then_some(chemin)
        };
        let mut pieces = lister(&donnees, "pieces", ".jsonl")?;
        let pieces_signatures = lister(&donnees, "pieces-signatures", ".jsonl")?;
        pieces.retain(|p| !pieces_signatures.contains(p));
        Ok(Fichiers {
            enregistrements: lister(&donnees, "enregistrements", ".jsonl")?,
            signatures: lister(&donnees, "signatures", ".jsonl")?,
            trousseau: existe("trousseau.json"),
            sources: existe("sources.json"),
            politiques: lister(&repertoire.join("politiques"), "", ".json")?,
            politiques_integrees: true,
            pieces,
            pieces_signatures,
            jeux: lister(&repertoire.join("referentiel"), "jeux", ".jsonl")?,
            ancre: None,
            manifeste: existe(tilo_fiscal::export::chemins::MANIFESTE),
            racine: Some(repertoire.to_path_buf()),
            memoire: Memoire::new(),
        })
    }

    /// Lit et contrôle la forme de tous les fichiers.
    pub fn lire(&self) -> Result<Export, ErreurLecture> {
        if self.enregistrements.is_empty() {
            return Err(ErreurLecture::Incomplet(
                "aucun fichier d'enregistrements (donnees/enregistrements*.jsonl ou --enregistrements)"
                    .to_owned(),
            ));
        }
        if self.signatures.is_empty() {
            return Err(ErreurLecture::Incomplet(
                "aucun fichier de signatures (donnees/signatures*.jsonl ou --signatures)"
                    .to_owned(),
            ));
        }
        let chemin_trousseau = self.trousseau.as_deref().ok_or_else(|| {
            ErreurLecture::Incomplet(
                "trousseau de clés publiques absent (trousseau.json ou --trousseau)".to_owned(),
            )
        })?;
        let chemin_sources = self.sources.as_deref().ok_or_else(|| {
            ErreurLecture::Incomplet(
                "déclaration des sources absente (sources.json ou --sources)".to_owned(),
            )
        })?;

        let (politiques, ids_politiques) =
            lire_politiques(&self.memoire, &self.politiques, self.politiques_integrees)?;
        let (trousseau, key_ids) = lire_trousseau(&self.memoire, chemin_trousseau)?;
        let nb_cles = key_ids.len();
        let sources = lire_sources(&self.memoire, chemin_sources)?;

        let mut chaines: BTreeMap<SourceId, ChaineLue> = BTreeMap::new();
        for chemin in &self.enregistrements {
            for (ligne, texte) in lignes(&self.memoire, chemin)? {
                let enregistrement =
                    lire_enregistrement(&texte).map_err(|detail| ErreurLecture::Ligne {
                        chemin: affichage(chemin),
                        ligne,
                        detail,
                    })?;
                let chaine = chaines
                    .entry(enregistrement.en_tete.source_id.clone())
                    .or_default();
                chaine.enregistrements.push(enregistrement);
                chaine.positions.push(Position {
                    fichier: affichage(chemin),
                    ligne,
                });
            }
        }

        // Signatures, rangées par (source, seq) puis par rang.
        let signatures = lire_signatures(&self.memoire, &self.signatures)?;

        let mut rattachees: BTreeSet<(String, u64)> = BTreeSet::new();
        for (source_id, chaine) in &mut chaines {
            for enregistrement in &mut chaine.enregistrements {
                let cle = (
                    source_id.as_str().to_owned(),
                    enregistrement.en_tete.seq.get(),
                );
                if let Some(rangees) = signatures.get(&cle) {
                    enregistrement.signatures = rangees.values().map(|(s, _)| s.clone()).collect();
                    rattachees.insert(cle);
                }
            }
        }
        let signatures_orphelines = signatures
            .into_iter()
            .filter(|(cle, _)| !rattachees.contains(cle))
            .flat_map(|((source_id, seq), rangees)| {
                rangees
                    .into_iter()
                    .map(move |(idx, (_, position))| SignatureOrpheline {
                        source_id: source_id.clone(),
                        seq,
                        idx,
                        position,
                    })
            })
            .collect();

        // Toute source lue doit être déclarée : sans genèse, le premier chaînage est invérifiable.
        if let Some(inconnue) = chaines.keys().find(|s| !sources.contains_key(*s)) {
            return Err(fichier(
                chemin_sources,
                format!(
                    "la source {inconnue} figure dans les enregistrements mais n'est pas déclarée (genèse inconnue)"
                ),
            ));
        }

        let (pieces, orphelines_pieces) =
            lire_pieces(&self.memoire, &self.pieces, &self.pieces_signatures)?;
        let mut signatures_orphelines: Vec<SignatureOrpheline> = signatures_orphelines;
        signatures_orphelines.extend(orphelines_pieces);
        let mut jeux = Vec::new();
        for chemin in &self.jeux {
            for (ligne, texte) in lignes(&self.memoire, chemin)? {
                jeux.push(lire_jeu(&texte).map_err(|detail| ErreurLecture::Ligne {
                    chemin: affichage(chemin),
                    ligne,
                    detail,
                })?);
            }
        }
        let ancre = self
            .ancre
            .as_deref()
            .map(|c| lire_ancre(&self.memoire, c))
            .transpose()?;
        let manifeste = match (&self.manifeste, &self.racine) {
            (Some(chemin), Some(racine)) => Some(self.recouper_manifeste(chemin, racine)?),
            _ => None,
        };

        Ok(Export {
            sources,
            chaines,
            signatures_orphelines,
            trousseau,
            nb_cles,
            politiques,
            ids_politiques,
            key_ids,
            pieces,
            jeux,
            ancre,
            manifeste,
        })
    }

    /// Recoupe le manifeste de l'export avec les fichiers : chaque fichier listé doit exister avec
    /// le SHA-512 et la taille déclarés, et chaque fichier lu sous la racine doit être listé.
    fn recouper_manifeste(
        &self,
        chemin: &Path,
        racine: &Path,
    ) -> Result<ManifesteLu, ErreurLecture> {
        let octets = lire_octets(&self.memoire, chemin)?
            .ok_or_else(|| fichier(chemin, "manifeste introuvable"))?;
        let mut divergences = Vec::new();
        let fichiers = match tilo_fiscal::export::lire_manifeste(&octets) {
            Ok(f) => f,
            Err(e) => {
                divergences.push(format!("manifeste illisible : {e}"));
                Vec::new()
            }
        };
        for f in &fichiers {
            match lire_octets(&self.memoire, &racine.join(&f.chemin))? {
                None => {
                    divergences.push(format!("{} : listé par le manifeste mais absent", f.chemin))
                }
                Some(contenu) => {
                    let taille = u64::try_from(contenu.len()).unwrap_or(u64::MAX);
                    if tilo_fiscal::hachage::sha512(&contenu) != f.sha512 || taille != f.taille {
                        divergences.push(format!(
                            "{} : contenu différent de celui scellé par le manifeste (SHA-512 ou taille)",
                            f.chemin
                        ));
                    }
                }
            }
        }
        let lus = self
            .enregistrements
            .iter()
            .chain(&self.signatures)
            .chain(&self.pieces)
            .chain(&self.pieces_signatures)
            .chain(&self.jeux)
            .chain(&self.politiques)
            .chain(self.trousseau.iter())
            .chain(self.sources.iter());
        if !fichiers.is_empty() {
            for lu in lus {
                let Ok(relatif) = lu.strip_prefix(racine) else {
                    continue; // fichier donné hors de l'export (option de ligne de commande)
                };
                let relatif = relatif
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                if !fichiers.iter().any(|f| f.chemin == relatif) {
                    divergences.push(format!(
                        "{relatif} : fichier lu non couvert par le manifeste"
                    ));
                }
            }
        }
        Ok(ManifesteLu {
            sha512: tilo_fiscal::hachage::sha512(&octets),
            nb_fichiers: fichiers.len(),
            divergences,
        })
    }
}

/// Octets d'un fichier (mémoire, sinon disque) ; `None` s'il n'existe pas.
fn lire_octets(memoire: &Memoire, chemin: &Path) -> Result<Option<Vec<u8>>, ErreurLecture> {
    if let Some(octets) = memoire.get(chemin) {
        return Ok(Some(octets.clone()));
    }
    match fs::read(chemin) {
        Ok(o) => Ok(Some(o)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(chemin, e)),
    }
}

/// Lignes non vides d'un fichier JSONL, numérotées à partir de 1.
/// Texte d'un fichier : contenu en mémoire s'il y est, sinon lu sur le disque.
fn lire_texte(memoire: &Memoire, chemin: &Path) -> Result<String, ErreurLecture> {
    match memoire.get(chemin) {
        Some(octets) => {
            String::from_utf8(octets.clone()).map_err(|_| fichier(chemin, "contenu non UTF-8"))
        }
        None => fs::read_to_string(chemin).map_err(|e| io(chemin, e)),
    }
}

fn lignes(memoire: &Memoire, chemin: &Path) -> Result<Vec<(usize, String)>, ErreurLecture> {
    let texte = lire_texte(memoire, chemin)?;
    if texte.starts_with('\u{feff}') {
        return Err(fichier(
            chemin,
            "BOM UTF-8 interdit en JSONL (archivage.md § 5.4)",
        ));
    }
    Ok(texte
        .split('\n')
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| (i.saturating_add(1), l.to_owned()))
        .collect())
}

fn lire_json<T: for<'de> Deserialize<'de>>(
    memoire: &Memoire,
    chemin: &Path,
) -> Result<T, ErreurLecture> {
    let texte = lire_texte(memoire, chemin)?;
    serde_json::from_str(&texte).map_err(|e| fichier(chemin, format!("JSON invalide : {e}")))
}

fn empreinte(champ: &str, texte: &str) -> Result<Empreinte512, String> {
    Empreinte512::depuis_hex(texte).map_err(|e| format!("champ « {champ} » : {e}"))
}

fn key_id(texte: &str) -> Result<KeyId, String> {
    empreinte("key_id", texte).map(|e| KeyId::depuis_octets(*e.octets()))
}

fn source(texte: &str) -> Result<SourceId, String> {
    SourceId::nouveau(texte).map_err(|e| e.to_string())
}

// --- enregistrements.jsonl (archivage.md § 5.4) ---------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LigneEnregistrement<'a> {
    #[serde(borrow)]
    canon: &'a RawValue,
    canon_v: u16,
    hash: String,
    hash_alg: u16,
    num_doc: u64,
    politique_id: String,
    prev_hash: String,
    #[serde(default)]
    prev_type_hash: Option<String>,
    seq: u64,
    source_id: String,
    type_enr: String,
}

/// Lit une ligne d'enregistrement. Le canon est repris **octet pour octet** depuis la ligne
/// (sous-chaîne `canon`) : c'est le flux haché et signé (archivage.md § 5.4, LEG-ARCH-02).
fn lire_enregistrement(texte: &str) -> Result<EnregistrementScelle, String> {
    let l: LigneEnregistrement<'_> = serde_json::from_str(texte)
        .map_err(|e| format!("ligne d'enregistrement invalide : {e}"))?;
    let en_tete = EnTete {
        source_id: source(&l.source_id)?,
        seq: Seq::depuis_lecture(l.seq).map_err(|e| format!("champ « seq » : {e}"))?,
        type_enr: TypeEnr::nouveau(&l.type_enr).map_err(|e| e.to_string())?,
        num_doc: NumDoc::depuis_lecture(l.num_doc)
            .map_err(|e| format!("champ « num_doc » : {e}"))?,
        hash_alg: AlgoHachage::depuis_code(l.hash_alg),
        canon_v: l.canon_v,
        politique_id: PolitiqueId::nouveau(&l.politique_id).map_err(|e| e.to_string())?,
        prev_hash: empreinte("prev_hash", &l.prev_hash)?,
        prev_type_hash: l
            .prev_type_hash
            .as_deref()
            .map(|h| empreinte("prev_type_hash", h))
            .transpose()?,
    };
    Ok(EnregistrementScelle {
        en_tete,
        canon: l.canon.get().as_bytes().to_vec(),
        hash: empreinte("hash", &l.hash)?,
        signatures: Vec::new(),
    })
}

// --- signatures.jsonl (archivage.md § 5.4) --------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LigneSignature {
    alg_id: u16,
    idx: usize,
    key_id: String,
    role: String,
    seq: u64,
    source_id: String,
    valeur: String,
}

fn lire_signature(texte: &str) -> Result<(String, u64, usize, SignatureEnregistrement), String> {
    let l: LigneSignature =
        serde_json::from_str(texte).map_err(|e| format!("ligne de signature invalide : {e}"))?;
    let role = match l.role.as_str() {
        "EMETTEUR" => RoleSignature::Emetteur,
        "SURSIGNATURE" => RoleSignature::Sursignature,
        "TEMOIN" => RoleSignature::Temoin,
        autre => return Err(format!("rôle de signature inconnu : {autre:?}")),
    };
    let valeur = STANDARD
        .decode(l.valeur.as_bytes())
        .map_err(|e| format!("champ « valeur » : base64 invalide ({e})"))?;
    Ok((
        l.source_id,
        l.seq,
        l.idx,
        SignatureEnregistrement {
            alg_id: AlgId::depuis_code(l.alg_id),
            key_id: key_id(&l.key_id)?,
            role,
            valeur,
        },
    ))
}

// --- trousseau.json (format propre à l'outil) -----------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FichierTrousseau {
    format: String,
    cles: Vec<CleJson>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CleJson {
    alg_id: u16,
    spki_der: String,
    #[serde(default)]
    source_id: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
}

fn lire_trousseau(
    memoire: &Memoire,
    chemin: &Path,
) -> Result<(Trousseau, Vec<KeyId>), ErreurLecture> {
    let f: FichierTrousseau = lire_json(memoire, chemin)?;
    if f.format != FORMAT_TROUSSEAU {
        return Err(format_non_pris(chemin, &f.format, FORMAT_TROUSSEAU));
    }
    let mut trousseau = Trousseau::new();
    let mut key_ids = Vec::with_capacity(f.cles.len());
    for (i, c) in f.cles.iter().enumerate() {
        let erreur =
            |detail: String| fichier(chemin, format!("clé n° {} : {detail}", i.saturating_add(1)));
        let spki = STANDARD
            .decode(c.spki_der.as_bytes())
            .map_err(|e| erreur(format!("spki_der : base64 invalide ({e})")))?;
        let restriction = c
            .source_id
            .as_deref()
            .map(source)
            .transpose()
            .map_err(erreur)?;
        let cle = CleVerification::nouvelle(AlgId::depuis_code(c.alg_id), spki, restriction);
        // key_id = SHA-512(SPKI DER) est recalculé ; la valeur déclarée n'est qu'un recoupement.
        if let Some(declare) = c.key_id.as_deref()
            && key_id(declare).map_err(erreur)? != *cle.key_id()
        {
            return Err(erreur(
                "key_id déclaré différent de SHA-512(spki_der)".to_owned(),
            ));
        }
        key_ids.push(*cle.key_id());
        trousseau.ajouter(cle).map_err(|e| erreur(e.to_string()))?;
    }
    Ok((trousseau, key_ids))
}

// --- sources.json (format propre à l'outil) -------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FichierSources {
    format: String,
    sources: Vec<SourceJson>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceJson {
    source_id: String,
    #[serde(default)]
    genese: Option<String>,
    #[serde(default)]
    genese_parametres: Option<GeneseJson>,
    #[serde(default)]
    reprise: Option<RepriseJson>,
    #[serde(default)]
    tete_attendue: Option<TeteJson>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneseJson {
    siren: String,
    key_id_pq: String,
    key_id_cl: String,
    #[serde(default)]
    tete_source_precedente: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepriseJson {
    seq: u64,
    hash: String,
    #[serde(default)]
    par_type: BTreeMap<String, CompteurJson>,
    #[serde(default)]
    rang_politique: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompteurJson {
    num_doc: u64,
    hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TeteJson {
    seq: u64,
    hash: String,
}

fn tete(t: &TeteJson) -> Result<TeteAttendue, String> {
    Ok(TeteAttendue {
        seq: Seq::depuis_lecture(t.seq).map_err(|e| format!("tête attendue : {e}"))?,
        hash: empreinte("tete_attendue.hash", &t.hash)?,
    })
}

fn source_declaree(s: &SourceJson) -> Result<(SourceId, SourceDeclaree), String> {
    let source_id = source(&s.source_id)?;
    let declaree = s
        .genese
        .as_deref()
        .map(|g| empreinte("genese", g))
        .transpose()?;
    let recalculee = s
        .genese_parametres
        .as_ref()
        .map(|p| -> Result<Empreinte512, String> {
            let parametres = ParametresGenese {
                siren: Siren::nouveau(&p.siren).map_err(|e| e.to_string())?,
                source_id: source_id.clone(),
                key_id_pq: key_id(&p.key_id_pq)?,
                key_id_cl: key_id(&p.key_id_cl)?,
                tete_source_precedente: p
                    .tete_source_precedente
                    .as_deref()
                    .map(|h| empreinte("tete_source_precedente", h))
                    .transpose()?,
            };
            genese(&parametres).map_err(|e| e.to_string())
        })
        .transpose()?;
    // La genèse recalculée depuis ses paramètres fait foi ; une genèse déclarée différente est
    // rapportée comme anomalie (INV-INALT-03).
    let (genese_retenue, genese_incoherente) = match (declaree, recalculee) {
        (_, Some(r)) => (r, declaree.filter(|d| *d != r).map(|d| (d, r))),
        (Some(d), None) => (d, None),
        (None, None) => {
            return Err("« genese » ou « genese_parametres » obligatoire".to_owned());
        }
    };
    let (depart, reprise_seq) = match &s.reprise {
        None => (
            EtatChaine::depuis_genese(source_id.clone(), genese_retenue),
            None,
        ),
        Some(r) => {
            let mut par_type = BTreeMap::new();
            for (type_enr, c) in &r.par_type {
                par_type.insert(
                    TypeEnr::nouveau(type_enr).map_err(|e| e.to_string())?,
                    (
                        NumDoc::depuis_lecture(c.num_doc).map_err(|e| e.to_string())?,
                        empreinte("reprise.par_type.hash", &c.hash)?,
                    ),
                );
            }
            let seq = Seq::depuis_lecture(r.seq).map_err(|e| format!("reprise : {e}"))?;
            (
                EtatChaine::reprise(
                    source_id.clone(),
                    genese_retenue,
                    (seq, empreinte("reprise.hash", &r.hash)?),
                    par_type,
                    r.rang_politique,
                ),
                Some(r.seq),
            )
        }
    };
    Ok((
        source_id,
        SourceDeclaree {
            depart,
            reprise_seq,
            tete_attendue: s.tete_attendue.as_ref().map(tete).transpose()?,
            genese_incoherente,
        },
    ))
}

fn lire_sources(
    memoire: &Memoire,
    chemin: &Path,
) -> Result<BTreeMap<SourceId, SourceDeclaree>, ErreurLecture> {
    let f: FichierSources = lire_json(memoire, chemin)?;
    if f.format != FORMAT_SOURCES {
        return Err(format_non_pris(chemin, &f.format, FORMAT_SOURCES));
    }
    let mut sources = BTreeMap::new();
    for s in &f.sources {
        let (id, declaree) = source_declaree(s)
            .map_err(|e| fichier(chemin, format!("source {:?} : {e}", s.source_id)))?;
        if sources.insert(id, declaree).is_some() {
            return Err(fichier(
                chemin,
                format!("source {:?} déclarée deux fois", s.source_id),
            ));
        }
    }
    Ok(sources)
}

// --- politiques (format propre à l'outil) ---------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolitiqueJson {
    format: String,
    id: String,
    rang: u32,
    hash_algs: Vec<u16>,
    canon_versions: Vec<u16>,
    algs_obligatoires: Vec<u16>,
    algs_acceptes: Vec<u16>,
    ecole: bool,
    tolerance_horloge_ms: u32,
}

fn lire_politiques(
    memoire: &Memoire,
    chemins: &[PathBuf],
    integrees: bool,
) -> Result<(RegistrePolitiques, Vec<String>), ErreurLecture> {
    let mut registre = RegistrePolitiques::new();
    let mut ids = Vec::new();
    let mut ajouter =
        |p: PolitiqueVerification, chemin: Option<&Path>| -> Result<(), ErreurLecture> {
            let id = p.id().as_str().to_owned();
            registre.ajouter(p).map_err(|e| match chemin {
                Some(c) => fichier(c, e.to_string()),
                None => ErreurLecture::Usage(e.to_string()),
            })?;
            ids.push(id);
            Ok(())
        };
    if integrees {
        ajouter(PolitiqueVerification::pol_fr_2027_1(), None)?;
        ajouter(PolitiqueVerification::pol_fr_ecole_2027_1(), None)?;
    }
    for chemin in chemins {
        let p: PolitiqueJson = lire_json(memoire, chemin)?;
        if p.format != FORMAT_POLITIQUE {
            return Err(format_non_pris(chemin, &p.format, FORMAT_POLITIQUE));
        }
        let algs = |v: &[u16]| v.iter().map(|c| AlgId::depuis_code(*c)).collect::<Vec<_>>();
        // Validation par tilo-fiscal : classique seul refusé (ADR 0001), algorithmes connus.
        let politique = PolitiqueVerification::nouvelle(
            PolitiqueId::nouveau(&p.id).map_err(|e| fichier(chemin, e.to_string()))?,
            p.rang,
            p.hash_algs
                .iter()
                .map(|c| AlgoHachage::depuis_code(*c))
                .collect(),
            p.canon_versions.clone(),
            algs(&p.algs_obligatoires),
            algs(&p.algs_acceptes),
            p.ecole,
            p.tolerance_horloge_ms,
        )
        .map_err(|e| fichier(chemin, e.to_string()))?;
        ajouter(politique, Some(chemin))?;
    }
    if ids.is_empty() {
        return Err(ErreurLecture::Usage(
            "aucune politique de vérification connue".to_owned(),
        ));
    }
    Ok((registre, ids))
}

fn format_non_pris(chemin: &Path, trouve: &str, attendu: &str) -> ErreurLecture {
    ErreurLecture::FormatNonPrisEnCharge {
        chemin: affichage(chemin),
        detail: format!("{trouve:?} au lieu de {attendu:?}"),
    }
}

// --- pieces*.jsonl : enregistrements isolés d'autres chaînes ----------------------------------

type SignaturesRangees =
    BTreeMap<(String, u64), BTreeMap<usize, (SignatureEnregistrement, Position)>>;

fn lire_signatures(
    memoire: &Memoire,
    chemins: &[PathBuf],
) -> Result<SignaturesRangees, ErreurLecture> {
    let mut signatures: SignaturesRangees = BTreeMap::new();
    for chemin in chemins {
        for (ligne, texte) in lignes(memoire, chemin)? {
            let erreur = |detail: String| ErreurLecture::Ligne {
                chemin: affichage(chemin),
                ligne,
                detail,
            };
            let (source_id, seq, idx, signature) = lire_signature(&texte).map_err(erreur)?;
            let position = Position {
                fichier: affichage(chemin),
                ligne,
            };
            let rangees = signatures.entry((source_id.clone(), seq)).or_default();
            if rangees.insert(idx, (signature, position)).is_some() {
                return Err(erreur(format!(
                    "signature n° {idx} de {source_id} seq {seq} en double"
                )));
            }
        }
    }
    Ok(signatures)
}

fn lire_pieces(
    memoire: &Memoire,
    chemins: &[PathBuf],
    chemins_signatures: &[PathBuf],
) -> Result<(PiecesLues, Vec<SignatureOrpheline>), ErreurLecture> {
    let mut pieces = PiecesLues::default();
    for chemin in chemins {
        for (ligne, texte) in lignes(memoire, chemin)? {
            let e = lire_enregistrement(&texte).map_err(|detail| ErreurLecture::Ligne {
                chemin: affichage(chemin),
                ligne,
                detail,
            })?;
            pieces.enregistrements.push(e);
            pieces.positions.push(Position {
                fichier: affichage(chemin),
                ligne,
            });
        }
    }
    let mut signatures = lire_signatures(memoire, chemins_signatures)?;
    for e in &mut pieces.enregistrements {
        let cle = (e.en_tete.source_id.as_str().to_owned(), e.en_tete.seq.get());
        if let Some(rangees) = signatures.remove(&cle) {
            e.signatures = rangees.into_values().map(|(s, _)| s).collect();
        }
    }
    let orphelines = signatures
        .into_iter()
        .flat_map(|((source_id, seq), rangees)| {
            rangees
                .into_iter()
                .map(move |(idx, (_, position))| SignatureOrpheline {
                    source_id: source_id.clone(),
                    seq,
                    idx,
                    position,
                })
        })
        .collect();
    Ok((pieces, orphelines))
}

// --- referentiel/jeux*.jsonl --------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LigneJeu {
    jeu_hash: String,
    manifeste: String,
    versions: Vec<VersionJson>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionJson {
    domaine: String,
    objet_id: String,
    version: u32,
    canon: String,
}

fn lire_jeu(texte: &str) -> Result<JeuExporte, String> {
    let l: LigneJeu =
        serde_json::from_str(texte).map_err(|e| format!("ligne de jeu invalide : {e}"))?;
    let b64 = |champ: &str, v: &str| {
        STANDARD
            .decode(v.as_bytes())
            .map_err(|e| format!("champ « {champ} » : base64 invalide ({e})"))
    };
    let mut versions = BTreeMap::new();
    for v in &l.versions {
        let cle = (v.domaine.clone(), v.objet_id.clone(), v.version);
        if versions.insert(cle, b64("canon", &v.canon)?).is_some() {
            return Err(format!(
                "version {} {} {} en double",
                v.domaine, v.objet_id, v.version
            ));
        }
    }
    Ok(JeuExporte {
        jeu_hash: empreinte("jeu_hash", &l.jeu_hash)?,
        manifeste: b64("manifeste", &l.manifeste)?,
        versions,
    })
}

// --- ancre (format propre à l'outil, fournie hors export) -------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FichierAncre {
    format: String,
    key_ids: Vec<String>,
}

fn lire_ancre(memoire: &Memoire, chemin: &Path) -> Result<BTreeSet<KeyId>, ErreurLecture> {
    let f: FichierAncre = lire_json(memoire, chemin)?;
    if f.format != FORMAT_ANCRE {
        return Err(format_non_pris(chemin, &f.format, FORMAT_ANCRE));
    }
    f.key_ids
        .iter()
        .map(|k| key_id(k).map_err(|e| fichier(chemin, e)))
        .collect()
}

/// Analyse une tête attendue donnée en ligne de commande : `SOURCE=SEQ:HASH`.
pub fn analyser_tete(texte: &str) -> Result<(SourceId, TeteAttendue), ErreurLecture> {
    let usage = |detail: String| {
        ErreurLecture::Usage(format!(
            "--tete {texte:?} : {detail} (forme attendue : SOURCE=SEQ:HASH)"
        ))
    };
    let (s, reste) = texte
        .split_once('=')
        .ok_or_else(|| usage("« = » manquant".to_owned()))?;
    let (seq, hash) = reste
        .split_once(':')
        .ok_or_else(|| usage("« : » manquant".to_owned()))?;
    let source_id = source(s).map_err(&usage)?;
    let seq = seq
        .parse::<u64>()
        .map_err(|e| usage(format!("seq : {e}")))
        .and_then(|n| Seq::depuis_lecture(n).map_err(|e| usage(e.to_string())))?;
    let hash = empreinte("hash", hash).map_err(&usage)?;
    Ok((source_id, TeteAttendue { seq, hash }))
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
    fn tete_en_ligne_de_commande() {
        let h = "ab".repeat(64);
        let (s, t) = analyser_tete(&format!("P-E01-P03=7:{h}")).unwrap();
        assert_eq!(s.as_str(), "P-E01-P03");
        assert_eq!(t.seq.get(), 7);
        assert_eq!(t.hash.en_hex(), h);
        for faux in [
            "P-E01-P03",
            "P-E01-P03=7",
            "P-E01-P03=0:ab",
            "X=1:ab",
            &format!("P-E01-P03=1:{}", "AB".repeat(64)),
        ] {
            assert!(analyser_tete(faux).is_err(), "{faux}");
        }
    }

    #[test]
    fn canon_repris_octet_pour_octet() {
        let h = "cd".repeat(64);
        let ligne = format!(
            "{{\"canon\":{{\"t\":\"TICKET\",\"v\":1,\"x\":\"é\"}},\"canon_v\":1,\"hash\":\"{h}\",\"hash_alg\":1,\"num_doc\":1,\"politique_id\":\"POL-FR-2027-1\",\"prev_hash\":\"{h}\",\"seq\":1,\"source_id\":\"P-E01-P03\",\"type_enr\":\"TICKET\"}}"
        );
        let e = lire_enregistrement(&ligne).unwrap();
        assert_eq!(e.canon, "{\"t\":\"TICKET\",\"v\":1,\"x\":\"é\"}".as_bytes());
        assert_eq!(e.en_tete.prev_type_hash, None);
        // Champ inconnu refusé.
        assert!(lire_enregistrement(&ligne.replace("\"seq\"", "\"zz\":0,\"seq\"")).is_err());
    }
}
