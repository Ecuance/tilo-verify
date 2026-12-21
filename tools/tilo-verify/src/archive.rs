// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vérification complète d'une archive `FR-TILO-ARCHIVE/1` (archivage.md § 14.2, commande
//! `tilo-verify archive`) :
//!
//! 1. conteneur `FR-TILO-ZIP/1` lu strictement ([`crate::zip`]) ;
//! 2. manifeste JCS relu sans perte (schéma fermé de `tilo-fiscal`), contrôles internes
//!    (`ManifesteArchiveV1::valider` : nommage, couverture, racine de Merkle, rétention ≥ 10 ans) ;
//! 3. chaque entrée du ZIP listée au manifeste avec sa taille, son SHA-512 et son nombre de lignes,
//!    et réciproquement (AR § 8.1) ;
//! 4. signature détachée du manifeste (`manifeste.sig.json`, ML-DSA-87 **et** ECDSA P-384 de la
//!    chaîne `SRV-A`) et jeton RFC 3161 `manifeste.tsr` sur le SHA-512 du manifeste ;
//! 5. chaînes fiscales du ZIP vérifiées comme un export (chaînage, signatures, JET, contrôles
//!    métier), tête attendue = `hash_sortie` de la couverture (troncature détectée) ;
//! 6. couverture recalculée depuis les enregistrements (intervalles, comptes, plages de
//!    `num_doc`, racines de Merkle par source et de l'archive, AR § 8.2) ;
//! 7. sceau externe, s'il est fourni : `.zip.sha512`, `.zip.sig` (`FR-TILO-SCEAU/1`) et
//!    `.zip.tsr` sur le SHA-512 du ZIP complet (AR § 9.3) ;
//! 8. chaînage avec l'archive précédente de la série (AR § 8.3) : référence du manifeste égale à
//!    l'enregistrement `ARCHIVE` inscrit dans `SRV-A`, continuité par source (`seq_debut` =
//!    `seq_fin` + 1 et `prev_hash_entree` = `hash_sortie`), aucune archive omise ;
//! 9. totaux de contrôle (AR § 8.1) recalculés depuis les clôtures journalières et le grand total
//!    perpétuel ([`TotauxSource::depuis_enregistrements`]) et recoupés avec le manifeste ;
//! 10. notice et copie des sources de `tilo-verify` présentes (AR § 6.4, § 14.6) ;
//! 11. preuves de conservation RFC 4998 `.zip.ers.<n>` ([`crate::ers`]) : la plus récente est
//!     vérifiée (chemins réduits, jetons, chronologie), les précédentes en sont des préfixes.
//!
//! Codes de sortie (AR § 14.4) : 1 falsification ou corruption, 2 entrée manquante, 3 conforme avec
//! avertissements (ancre externe, certificat de TSA reconnu ou sceau externe non fournis,
//! signature de TSA non vérifiable),
//! 4 format non pris en charge.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use tilo_fiscal::archive::{ArchiveCanonV1, CouvertureArchive, ManifesteArchiveV1, TotauxSource};
use tilo_fiscal::canon;
use tilo_fiscal::hachage::{Empreinte512, sha512};
use tilo_fiscal::numerotation::{SourceId, TypeEnr};
use tilo_fiscal::sceau::{ContexteSceau, ErreurSceau, Sceau, SignatureManifeste};
use tilo_fiscal::signature::{Verificateur, verificateurs_croises};

use crate::ers::{self, ErreurErs};
use crate::horodatage::{JetonVerifie, SignatureTsa, verifier_jeton};
use crate::lecture::{ErreurLecture, Export, Fichiers, Memoire};
use crate::rapport::{
    AnomalieRapport, GRAVITE_INCOMPLET, GRAVITE_INTEGRITE, Rapport, ResumeArchive,
};
use crate::verification::{Options, verifier_export_avec};
use crate::zip::{FICHIERS_FINAUX, lire_zip};

/// Chemins normalisés dans l'archive (AR § 6.2 ; formats d'entrée de l'outil, README).
pub mod chemins {
    /// Enregistrements scellés (fait foi).
    pub const ENREGISTREMENTS: &str = "donnees/enregistrements.jsonl";
    /// Signatures des enregistrements.
    pub const SIGNATURES: &str = "donnees/signatures.jsonl";
    /// Pièces de contexte d'une couverture reprise (AR § 8.3) : clôtures et enregistrements
    /// antérieurs au segment, couverts par l'archive précédente, cités par les clôtures du
    /// segment. Facultatif ; hors couverture et hors Merkle.
    pub const PIECES: &str = "donnees/pieces.jsonl";
    /// Signatures des pièces de contexte.
    pub const PIECES_SIGNATURES: &str = "donnees/pieces-signatures.jsonl";
    /// Déclaration des sources (`TILO-VERIFY-SOURCES/1`) : genèse ou reprise, tête attendue.
    pub const SOURCES: &str = "preuves/sources.json";
    /// Racines de Merkle (lisible, informatif).
    pub const MERKLE: &str = "preuves/merkle.json";
    /// Trousseau des clés publiques (`TILO-VERIFY-TROUSSEAU/1`, en attendant la PKI).
    pub const TROUSSEAU: &str = "pki/trousseau.json";
    /// Jeux de référentiel cités.
    pub const JEUX: &str = "referentiel/jeux.jsonl";
    /// Manifeste JCS.
    pub const MANIFESTE: &str = "manifeste.json";
    /// Signature détachée du manifeste.
    pub const SIGNATURE_MANIFESTE: &str = "manifeste.sig.json";
    /// Jeton RFC 3161 du manifeste.
    pub const JETON_MANIFESTE: &str = "manifeste.tsr";
}

/// Source dont les clés scellent le manifeste et le ZIP (AR § 9.2).
pub const SOURCE_SCEAU: &str = "SRV-A";

/// Nombre de lignes déclaré au manifeste pour un fichier texte ligne à ligne (JSONL, CSV) :
/// nombre de fins de ligne `\n`. `None` pour les autres fichiers.
#[must_use]
pub fn nombre_lignes(chemin: &str, contenu: &[u8]) -> Option<u64> {
    (chemin.ends_with(".jsonl") || chemin.ends_with(".csv"))
        .then(|| u64::try_from(contenu.iter().filter(|b| **b == b'\n').count()).unwrap_or(u64::MAX))
}

/// Fichiers compagnons d'une archive (sceau externe, AR § 9.3).
#[derive(Debug, Clone, Default)]
pub struct Compagnons {
    /// `<nom>.zip.sha512`.
    pub sha512: Option<Vec<u8>>,
    /// `<nom>.zip.sig`.
    pub sceau: Option<Vec<u8>>,
    /// `<nom>.zip.tsr`.
    pub jeton: Option<Vec<u8>>,
    /// Preuves RFC 4998 `<nom>.zip.ers.<n>`, triées par `n` croissant.
    pub preuves: Vec<(u32, Vec<u8>)>,
}

impl Compagnons {
    /// Lit les compagnons présents à côté du fichier ZIP (absents : `None`).
    pub fn a_cote_de(zip: &Path) -> Result<Self, ErreurLecture> {
        let lire = |suffixe: &str| -> Result<Option<Vec<u8>>, ErreurLecture> {
            let mut nom = zip.as_os_str().to_owned();
            nom.push(suffixe);
            let chemin = PathBuf::from(nom);
            if chemin.is_file() {
                std::fs::read(&chemin)
                    .map(Some)
                    .map_err(|erreur| ErreurLecture::Io {
                        chemin: chemin.to_string_lossy().into_owned(),
                        erreur,
                    })
            } else {
                Ok(None)
            }
        };
        let mut preuves = Vec::new();
        if let (Some(nom), Some(dossier)) = (zip.file_name(), zip.parent()) {
            let prefixe = format!("{}{}", nom.to_string_lossy(), ers::SUFFIXE);
            let dossier = if dossier.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dossier
            };
            let lecture = std::fs::read_dir(dossier).map_err(|erreur| ErreurLecture::Io {
                chemin: dossier.to_string_lossy().into_owned(),
                erreur,
            })?;
            for entree in lecture.flatten() {
                let n = entree.file_name().to_string_lossy().into_owned();
                if let Some(rang) = n
                    .strip_prefix(&prefixe)
                    .filter(|r| !r.starts_with('0'))
                    .and_then(|r| r.parse::<u32>().ok())
                    && let Some(octets) = lire(&format!("{}{rang}", ers::SUFFIXE))?
                {
                    preuves.push((rang, octets));
                }
            }
        }
        preuves.sort_by_key(|(n, _)| *n);
        Ok(Compagnons {
            sha512: lire(".sha512")?,
            sceau: lire(".sig")?,
            jeton: lire(".tsr")?,
            preuves,
        })
    }
}

struct Constat {
    anomalies: Vec<AnomalieRapport>,
    avertissements: Vec<String>,
    controles: Vec<String>,
}

impl Constat {
    fn anomalie(
        &mut self,
        code: &'static str,
        invariant: &'static str,
        gravite: &'static str,
        message: String,
    ) {
        self.anomalies.push(AnomalieRapport {
            code,
            invariant,
            message,
            index: None,
            seq: None,
            position: None,
            type_enr: None,
            gravite,
        });
    }

    fn integrite(
        &mut self,
        code: &'static str,
        invariant: &'static str,
        message: impl Into<String>,
    ) {
        self.anomalie(code, invariant, GRAVITE_INTEGRITE, message.into());
    }

    fn incomplet(
        &mut self,
        code: &'static str,
        invariant: &'static str,
        message: impl Into<String>,
    ) {
        self.anomalie(code, invariant, GRAVITE_INCOMPLET, message.into());
    }
}

fn lire_manifeste(octets: &[u8]) -> Result<ManifesteArchiveV1, ErreurLecture> {
    // Format et version d'abord : une archive plus récente que l'outil donne le code 4.
    let valeur = canon::decoder(octets)
        .map_err(|e| ErreurLecture::Integrite(format!("manifeste.json non canonique : {e}")))?;
    let champ = |k: &str| valeur.en_objet().and_then(|o| o.get(k)).cloned();
    let format = champ("format").and_then(|v| v.en_chaine().map(str::to_owned));
    let version = champ("format_version").and_then(|v| v.en_entier());
    if format.as_deref() != Some(tilo_fiscal::archive::FORMAT)
        || version != Some(tilo_fiscal::archive::FORMAT_VERSION)
    {
        return Err(ErreurLecture::FormatNonPrisEnCharge {
            chemin: chemins::MANIFESTE.to_owned(),
            detail: format!("format {format:?} version {version:?} (attendu FR-TILO-ARCHIVE 1)"),
        });
    }
    let m = ManifesteArchiveV1::depuis_canon(octets)
        .map_err(|e| ErreurLecture::Integrite(format!("manifeste.json invalide : {e}")))?;
    // Relu sans perte : le manifeste doit être exactement son encodage canonique.
    if canon::encoder(&m.en_valeur()).ok().as_deref() != Some(octets) {
        return Err(ErreurLecture::Integrite(
            "manifeste.json : octets différents de l'encodage canonique (JCS)".to_owned(),
        ));
    }
    Ok(m)
}

fn controler_fichiers(
    m: &ManifesteArchiveV1,
    contenus: &BTreeMap<String, Vec<u8>>,
    constat: &mut Constat,
) {
    let declares: BTreeMap<&str, _> = m.fichiers.iter().map(|f| (f.chemin.as_str(), f)).collect();
    for (chemin, contenu) in contenus {
        if FICHIERS_FINAUX.contains(&chemin.as_str()) {
            continue;
        }
        let Some(f) = declares.get(chemin.as_str()) else {
            constat.integrite(
                "ENTREE_NON_LISTEE",
                "AR-8.1",
                format!("{chemin} : entrée du ZIP absente du manifeste (ajout)"),
            );
            continue;
        };
        if u64::try_from(contenu.len()).ok() != Some(f.taille) || sha512(contenu) != f.empreinte {
            constat.integrite(
                "EMPREINTE_FICHIER",
                "AR-8.1",
                format!("{chemin} : taille ou SHA-512 différent du manifeste (fichier modifié)"),
            );
        } else if f.lignes != nombre_lignes(chemin, contenu) {
            constat.integrite(
                "LIGNES_FICHIER",
                "AR-8.1",
                format!("{chemin} : nombre de lignes différent du manifeste"),
            );
        }
    }
    for f in &m.fichiers {
        if !contenus.contains_key(&f.chemin) {
            constat.incomplet(
                "FICHIER_MANQUANT",
                "AR-14.4",
                format!("{} : fichier listé au manifeste absent du ZIP", f.chemin),
            );
        }
    }
    constat.controles.push(format!(
        "{} fichiers recoupés avec le manifeste (taille, SHA-512, lignes)",
        m.fichiers.len()
    ));
}

fn controler_couverture(m: &ManifesteArchiveV1, export: &Export, constat: &mut Constat) {
    let couvertes: BTreeSet<&SourceId> = m.couverture.iter().map(|c| &c.source_id).collect();
    for s in export.chaines.keys().filter(|s| !couvertes.contains(s)) {
        constat.integrite(
            "HORS_COUVERTURE",
            "AR-4.2",
            format!("{s} : enregistrements présents mais source absente de la couverture"),
        );
    }
    for c in &m.couverture {
        let Some(chaine) = export.chaines.get(&c.source_id) else {
            constat.incomplet(
                "COUVERTURE_ABSENTE",
                "AR-4.2",
                format!(
                    "{} : source couverte sans enregistrement dans l'archive",
                    c.source_id
                ),
            );
            continue;
        };
        match CouvertureArchive::depuis_enregistrements(&chaine.enregistrements) {
            Ok(recalculee) if recalculee == *c => {}
            Ok(_) => constat.integrite(
                "COUVERTURE_INCOHERENTE",
                "AR-8.2",
                format!(
                    "{} : couverture recalculée (intervalle, hashes d'entrée et de sortie, comptes, racine de Merkle) différente du manifeste",
                    c.source_id
                ),
            ),
            Err(e) => constat.integrite(
                "COUVERTURE_INCOHERENTE",
                "AR-4.2",
                format!("{} : {e}", c.source_id),
            ),
        }
    }
    constat.controles.push(format!(
        "couverture et racines de Merkle recalculées pour {} source(s)",
        m.couverture.len()
    ));
}

/// Notice en Markdown (AR § 6.4).
pub const NOTICE_MD: &str = "NOTICE_FR.md";
/// Notice HTML autoportante (AR § 6.4 ; tient lieu de PDF/A, voir le README de l'archivage).
pub const NOTICE_HTML: &str = "NOTICE_FR.html";
/// Répertoire des sources de `tilo-verify` embarquées (AR § 14.6).
pub const SOURCES_OUTIL: &str = "outils/sources/";

/// Chaînage avec l'archive précédente de la série (AR § 8.3, § 4.2) à partir de la chaîne
/// `SRV-A` contenue dans l'archive : les archives de même nature inscrites avant la demande y
/// figurent (enregistrements `ARCHIVE`).
fn controler_precedente(m: &ManifesteArchiveV1, export: &Export, constat: &mut Constat) {
    let inscrites: Vec<ArchiveCanonV1> = SourceId::nouveau(SOURCE_SCEAU)
        .ok()
        .and_then(|s| export.chaines.get(&s))
        .map(|c| {
            c.enregistrements
                .iter()
                .filter(|e| e.en_tete.type_enr == TypeEnr::ARCHIVE)
                .filter_map(|e| ArchiveCanonV1::depuis_canon(&e.canon).ok())
                .filter(|a| a.nature == m.nature && a.mode == m.mode())
                .collect()
        })
        .unwrap_or_default();
    let Some(p) = &m.archive_precedente else {
        if let Some(a) = inscrites.last() {
            constat.integrite(
                "ARCHIVE_PRECEDENTE_OMISE",
                "AR-8.3",
                format!(
                    "l'archive {} est inscrite dans SRV-A mais le manifeste ne cite aucune archive précédente",
                    a.nom
                ),
            );
        }
        for c in m.couverture.iter().filter(|c| c.seq_debut.get() != 1) {
            constat.incomplet(
                "ARCHIVE_PRECEDENTE_NON_CITEE",
                "AR-8.3",
                format!(
                    "{} : couverture à partir de seq {} sans archive précédente citée (début de chaîne hors série)",
                    c.source_id, c.seq_debut
                ),
            );
        }
        constat
            .controles
            .push("première archive de la série : couvertures depuis la genèse".to_owned());
        return;
    };
    let Some(inscrite) = inscrites.iter().find(|a| a.nom == p.nom) else {
        constat.avertissements.push(format!(
            "enregistrement ARCHIVE de l'archive précédente {} absent de la chaîne SRV-A de l'archive : chaînage à vérifier avec tilo-verify dossier",
            p.nom
        ));
        return;
    };
    if inscrite.zip_sha512 != p.zip_sha512 || inscrite.manifeste_sha512 != p.manifeste_sha512 {
        constat.integrite(
            "ARCHIVE_PRECEDENTE_INCOHERENTE",
            "AR-8.3",
            format!(
                "{} : SHA-512 du ZIP ou du manifeste cité différent de l'enregistrement ARCHIVE scellé dans SRV-A",
                p.nom
            ),
        );
    }
    if inscrites.last().is_some_and(|a| a.nom != p.nom) {
        constat.integrite(
            "ARCHIVE_PRECEDENTE_OMISE",
            "AR-8.3",
            format!(
                "une archive est inscrite dans SRV-A après {} : la précédente citée n'est pas la dernière",
                p.nom
            ),
        );
    }
    let mut continues = 0usize;
    for c in &m.couverture {
        let Some(avant) = inscrite
            .couverture
            .iter()
            .find(|x| x.source_id == c.source_id)
        else {
            continue;
        };
        if avant.seq_fin.succ().ok() == Some(c.seq_debut) && avant.hash_sortie == c.prev_hash_entree
        {
            continues = continues.saturating_add(1);
        } else {
            constat.integrite(
                "ARCHIVE_CONTINUITE",
                "AR-4.2",
                format!(
                    "{} : la couverture commence à seq {} mais l'archive précédente {} s'arrête à seq {} (trou, recouvrement ou hash d'entrée différent)",
                    c.source_id, c.seq_debut, p.nom, avant.seq_fin
                ),
            );
        }
    }
    constat.controles.push(format!(
        "chaînage avec l'archive précédente {} (enregistrement ARCHIVE de SRV-A) ; continuité vérifiée pour {continues} source(s)",
        p.nom
    ));
}

/// Totaux de contrôle du manifeste recoupés avec les clôtures journalières et le grand total
/// perpétuel des enregistrements de l'archive (AR § 8.1, CLAUDE.md règle 5).
fn controler_totaux(m: &ManifesteArchiveV1, export: &Export, constat: &mut Constat) {
    let mut recalcules = Vec::new();
    for c in &m.couverture {
        let Some(chaine) = export.chaines.get(&c.source_id) else {
            continue;
        };
        match TotauxSource::depuis_enregistrements(&chaine.enregistrements) {
            Ok(Some(t)) => recalcules.push(t),
            Ok(None) => {}
            Err(e) => {
                constat.integrite(
                    "TOTAUX_CONTROLE_INCOHERENTS",
                    "AR-8.1",
                    format!("{} : clôtures illisibles : {e}", c.source_id),
                );
                return;
            }
        }
    }
    if recalcules == m.totaux_par_source {
        constat.controles.push(format!(
            "totaux de contrôle recoupés avec les clôtures journalières et le grand total perpétuel pour {} source(s)",
            recalcules.len()
        ));
        return;
    }
    let sources: BTreeSet<&SourceId> = recalcules
        .iter()
        .chain(&m.totaux_par_source)
        .map(|t| &t.source_id)
        .collect();
    for s in sources {
        let a = recalcules.iter().find(|t| &t.source_id == s);
        let b = m.totaux_par_source.iter().find(|t| &t.source_id == s);
        if a != b {
            constat.integrite(
                "TOTAUX_CONTROLE_INCOHERENTS",
                "AR-8.1",
                format!(
                    "{s} : totaux de contrôle du manifeste différents de ceux recalculés depuis les clôtures (période, ventilation ou perpétuel)"
                ),
            );
        }
    }
}

/// Notice et copie des sources de l'outil (AR § 6.4, § 14.6) : leur empreinte est au manifeste
/// (contrôle des fichiers) ; leur absence est signalée.
fn controler_notice_outil(contenus: &BTreeMap<String, Vec<u8>>, constat: &mut Constat) {
    let notices: Vec<&str> = [NOTICE_MD, NOTICE_HTML]
        .into_iter()
        .filter(|n| contenus.contains_key(*n))
        .collect();
    if notices.len() == 2 {
        constat.controles.push(format!(
            "notice en français présente ({})",
            notices.join(", ")
        ));
    } else {
        constat.avertissements.push(format!(
            "notice incomplète : {NOTICE_MD} et {NOTICE_HTML} attendus (AR § 6.4)"
        ));
    }
    let sources = contenus
        .keys()
        .filter(|c| c.starts_with(SOURCES_OUTIL))
        .count();
    if contenus.contains_key(&format!("{SOURCES_OUTIL}tools/tilo-verify/Cargo.toml")) {
        constat.controles.push(format!(
            "sources de tilo-verify embarquées ({sources} fichiers sous {SOURCES_OUTIL}, empreintes au manifeste)"
        ));
    } else {
        constat.avertissements.push(format!(
            "sources de tilo-verify absentes de {SOURCES_OUTIL} (AR § 14.6)"
        ));
    }
}

fn maintenant_rfc3339() -> Option<String> {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis();
    tilo_fiscal::temps::Horodatage::depuis_ms_unix(i64::try_from(ms).ok()?)
        .ok()
        .map(tilo_fiscal::temps::Horodatage::en_rfc3339)
}

/// Preuves RFC 4998 (archivage.md § 10) : numérotation 1..n, la plus récente vérifiée
/// ([`ers::verifier`]), les précédentes préfixes de la suivante (jamais réécrites).
fn controler_preuves(
    nom: &str,
    preuves: &[(u32, Vec<u8>)],
    zip_sha512: &Empreinte512,
    tsa_reconnues: &BTreeSet<Empreinte512>,
    constat: &mut Constat,
) -> Result<(), ErreurLecture> {
    let Some((n, derniere)) = preuves.last() else {
        constat.avertissements.push(format!(
            "{nom}.ers.<n> non fourni : preuve de conservation RFC 4998 non vérifiée"
        ));
        return Ok(());
    };
    let fichier = format!("{nom}{}{n}", ers::SUFFIXE);
    if preuves
        .iter()
        .enumerate()
        .any(|(i, (k, _))| usize::try_from(*k).ok() != i.checked_add(1))
    {
        constat.incomplet(
            "PREUVE_ERS_MANQUANTE",
            "AR-10",
            format!("{nom}.ers.<n> : numérotation des preuves non contiguë depuis 1"),
        );
    }
    let horodatages = match ers::verifier(derniere, zip_sha512) {
        Ok(h) => h,
        Err(ErreurErs::NonPriseEnCharge(d)) => {
            return Err(ErreurLecture::FormatNonPrisEnCharge {
                chemin: fichier,
                detail: d,
            });
        }
        Err(e) => {
            constat.integrite(
                "PREUVE_ERS_INVALIDE",
                "AR-10 (RFC 4998)",
                format!("{fichier} : {e}"),
            );
            return Ok(());
        }
    };
    if let (Some(premier), Some(dernier)) = (horodatages.first(), horodatages.last()) {
        constat.controles.push(format!(
            "{fichier} : preuve RFC 4998 (DER) de {} horodatage(s) chaîné(s), du {} au {}",
            horodatages.len(),
            premier.jeton.date,
            dernier.jeton.date
        ));
        if let (Some(fin), Some(maintenant)) =
            (&dernier.jeton.certificat_tsa_fin, maintenant_rfc3339())
            && *fin < maintenant
        {
            constat.avertissements.push(format!(
                "{fichier} : certificat de la TSA du dernier horodatage expiré le {fin} : ré-horodatage RFC 4998 en retard"
            ));
        }
    }
    for h in &horodatages {
        controler_origine(
            &format!("{fichier} (horodatage {})", h.rang),
            &h.jeton,
            tsa_reconnues,
            constat,
        );
    }
    // Chaque preuve antérieure est un préfixe de la plus récente (ajout seul, RFC 4998 § 5.2).
    let recente = ers::lire(derniere).ok();
    for (k, octets) in preuves.iter().take(preuves.len().saturating_sub(1)) {
        let prefixe = match (ers::lire(octets), &recente) {
            (Ok(a), Some(b)) => {
                a.version == b.version
                    && a.digest_algorithms == b.digest_algorithms
                    && a.archive_time_stamp_sequence.len() == b.archive_time_stamp_sequence.len()
                    && a.archive_time_stamp_sequence
                        .iter()
                        .zip(&b.archive_time_stamp_sequence)
                        .all(|(x, y)| x.len() < y.len() && y.starts_with(x))
            }
            _ => false,
        };
        if !prefixe {
            constat.integrite(
                "PREUVE_ERS_INCOHERENTE",
                "AR-10 (RFC 4998)",
                format!(
                    "{nom}{}{k} : n'est pas un préfixe de {fichier} (preuve réécrite ?)",
                    ers::SUFFIXE
                ),
            );
        }
    }
    Ok(())
}

/// Options de vérification d'une archive.
#[derive(Debug, Clone, Default)]
pub struct OptionsArchive {
    /// Ancre de confiance externe des clés (`TILO-VERIFY-ANCRE/1`), fournie hors archive.
    pub ancre: Option<PathBuf>,
    /// SHA-512 des certificats de TSA reconnus, obtenus hors archive (option `--tsa-certificat`) :
    /// sans eux, l'origine des jetons n'est pas établie (avertissement).
    pub tsa_certificats: BTreeSet<Empreinte512>,
    /// Ignorer les fichiers compagnons.
    pub sans_compagnons: bool,
}

fn controler_jeton(
    nom: &str,
    jeton: Option<&[u8]>,
    empreinte: &Empreinte512,
    obligatoire: bool,
    tsa_reconnues: &BTreeSet<Empreinte512>,
    constat: &mut Constat,
) {
    let Some(jeton) = jeton else {
        if obligatoire {
            constat.incomplet("HORODATAGE_ABSENT", "AR-9.4", format!("{nom} absent"));
        } else {
            constat.avertissements.push(format!(
                "{nom} non fourni : date certaine de l'archive complète non vérifiée"
            ));
        }
        return;
    };
    match verifier_jeton(jeton, empreinte, None) {
        Ok(j) => {
            constat.controles.push(format!(
                "{nom} : horodatage RFC 3161 du {} (série {}, politique {})",
                j.date, j.serie, j.politique
            ));
            controler_origine(nom, &j, tsa_reconnues, constat);
        }
        Err(e) => constat.integrite("HORODATAGE_INVALIDE", "AR-9.4", format!("{nom} : {e}")),
    }
}

/// Signature et origine (certificat de TSA reconnu) d'un jeton déjà vérifié.
fn controler_origine(
    nom: &str,
    j: &JetonVerifie,
    tsa_reconnues: &BTreeSet<Empreinte512>,
    constat: &mut Constat,
) {
    match &j.signature {
        SignatureTsa::Verifiee(alg) => constat
            .controles
            .push(format!("{nom} : signature de la TSA vérifiée ({alg})")),
        SignatureTsa::NonVerifiee(motif) => constat.avertissements.push(format!(
            "{nom} : signature de la TSA non vérifiée : {motif}"
        )),
    }
    match j.certificat_tsa_sha512 {
        Some(c) if tsa_reconnues.contains(&c) => constat.controles.push(format!(
            "{nom} : certificat de la TSA reconnu (empreinte fournie hors archive)"
        )),
        Some(c) if !tsa_reconnues.is_empty() => constat.integrite(
            "HORODATAGE_TSA_INCONNUE",
            "AR-9.4",
            format!(
                "{nom} : certificat de TSA {} absent des certificats reconnus (--tsa-certificat)",
                c.en_hex().get(..16).unwrap_or_default()
            ),
        ),
        _ => constat.avertissements.push(format!(
            "{nom} : origine du jeton non établie (aucun certificat de TSA reconnu fourni par --tsa-certificat ; liste de confiance, LCR et OCSP non validées par cette version)"
        )),
    }
}

fn controler_signature(
    quoi: &str,
    r: Result<(), ErreurSceau>,
    code: &'static str,
    constat: &mut Constat,
) -> Result<(), ErreurLecture> {
    match r {
        Ok(()) => {
            constat.controles.push(format!(
                "{quoi} : ML-DSA-87 et ECDSA P-384 vérifiées ({})",
                tilo_fiscal::signature::IMPLEMENTATIONS_VERIFICATION
            ));
            Ok(())
        }
        Err(ErreurSceau::Format(f)) => Err(ErreurLecture::FormatNonPrisEnCharge {
            chemin: quoi.to_owned(),
            detail: f,
        }),
        Err(e) => {
            constat.integrite(code, "AR-9.2 (ADR 0001)", format!("{quoi} : {e}"));
            Ok(())
        }
    }
}

/// Vérifie une archive en mémoire. `nom` est le nom de fichier attendu (comparé au manifeste et
/// au sceau) ; `ancre` : ancre de confiance externe (`TILO-VERIFY-ANCRE/1`).
#[allow(clippy::too_many_lines)]
pub fn verifier_archive(
    zip: &[u8],
    nom: &str,
    compagnons: &Compagnons,
    options: &OptionsArchive,
) -> Result<Rapport, ErreurLecture> {
    let entrees = lire_zip(zip).map_err(|e| ErreurLecture::Integrite(e.to_string()))?;
    let nb_entrees = entrees.len();
    let contenus: BTreeMap<String, Vec<u8>> =
        entrees.into_iter().map(|e| (e.chemin, e.contenu)).collect();
    let obtenir = |c: &str| {
        contenus
            .get(c)
            .ok_or_else(|| ErreurLecture::Incomplet(format!("{c} absent de l'archive")))
    };
    let manifeste_octets = obtenir(chemins::MANIFESTE)?;
    let manifeste = lire_manifeste(manifeste_octets)?;
    let manifeste_sha512 = sha512(manifeste_octets);
    let zip_sha512 = sha512(zip);
    let mut constat = Constat {
        anomalies: Vec::new(),
        avertissements: Vec::new(),
        controles: vec!["conteneur conforme au profil FR-TILO-ZIP/1 (lecture stricte)".to_owned()],
    };
    match manifeste.valider() {
        Ok(()) => constat.controles.push(
            "manifeste : règles internes (nommage, couverture, Merkle, rétention ≥ 10 ans)"
                .to_owned(),
        ),
        Err(e) => constat.integrite("MANIFESTE_INCOHERENT", "AR-8.1", e.to_string()),
    }
    if manifeste.nom != nom {
        constat.integrite(
            "NOM_ARCHIVE",
            "AR-6.1",
            format!("fichier nommé {nom} mais manifeste de {}", manifeste.nom),
        );
    }
    controler_fichiers(&manifeste, &contenus, &mut constat);

    // Chaînes fiscales du ZIP, vérifiées comme un export (mêmes contrôles, mêmes codes).
    let prefixe = format!("{nom}!");
    let chemin = |c: &str| PathBuf::from(format!("{prefixe}{c}"));
    let mut memoire = Memoire::new();
    for (c, contenu) in &contenus {
        memoire.insert(chemin(c), contenu.clone());
    }
    let present = |c: &str| contenus.contains_key(c).then(|| chemin(c));
    let fichiers = Fichiers {
        enregistrements: present(chemins::ENREGISTREMENTS).into_iter().collect(),
        signatures: present(chemins::SIGNATURES).into_iter().collect(),
        trousseau: present(chemins::TROUSSEAU),
        sources: present(chemins::SOURCES),
        politiques: Vec::new(),
        politiques_integrees: true,
        pieces: present(chemins::PIECES).into_iter().collect(),
        pieces_signatures: present(chemins::PIECES_SIGNATURES).into_iter().collect(),
        jeux: present(chemins::JEUX).into_iter().collect(),
        ancre: options.ancre.clone(),
        manifeste: None,
        racine: None,
        memoire,
    };
    let export = fichiers.lire()?;
    // L'archive précédente citée est vérifiée avec son propre ZIP : sa couverture, antérieure
    // aux segments de celle-ci, n'est pas une entrée manquante (continuité contrôlée).
    let anterieures: Vec<Empreinte512> = manifeste
        .archive_precedente
        .iter()
        .map(|p| p.zip_sha512)
        .collect();
    let mut rapport = verifier_export_avec(
        &export,
        &Options {
            tetes: BTreeMap::new(),
            exiger_tete: true,
        },
        &anterieures,
    )?;
    controler_couverture(&manifeste, &export, &mut constat);
    controler_precedente(&manifeste, &export, &mut constat);
    controler_totaux(&manifeste, &export, &mut constat);
    controler_notice_outil(&contenus, &mut constat);

    // Signature détachée du manifeste et sceau externe : clés de SRV-A du trousseau.
    let source =
        SourceId::nouveau(SOURCE_SCEAU).map_err(|e| ErreurLecture::Usage(e.to_string()))?;
    let croises = verificateurs_croises();
    let verificateurs: Vec<&dyn Verificateur> =
        croises.iter().map(|v| v as &dyn Verificateur).collect();
    let cx = ContexteSceau {
        trousseau: &export.trousseau,
        source: &source,
        politiques: &export.politiques,
        verificateurs: &verificateurs,
    };
    let sig = obtenir(chemins::SIGNATURE_MANIFESTE)?;
    let r = SignatureManifeste::depuis_canon(sig).and_then(|s| {
        if s.mode != manifeste.mode() {
            return Err(ErreurSceau::Invalide(
                "mode de la signature ≠ mode du manifeste".to_owned(),
            ));
        }
        s.verifier(manifeste_octets, &cx)
    });
    controler_signature(
        chemins::SIGNATURE_MANIFESTE,
        r,
        "MANIFESTE_SIGNATURE_INVALIDE",
        &mut constat,
    )?;
    controler_jeton(
        chemins::JETON_MANIFESTE,
        contenus.get(chemins::JETON_MANIFESTE).map(Vec::as_slice),
        &manifeste_sha512,
        true,
        &options.tsa_certificats,
        &mut constat,
    );

    // Sceau externe (fichiers compagnons, AR § 9.3).
    match &compagnons.sha512 {
        None => constat
            .avertissements
            .push(format!("{nom}.sha512 non fourni")),
        Some(ligne) => {
            let attendu = tilo_fiscal::sceau::ligne_sha512sum(nom, &zip_sha512);
            if ligne.as_slice() == attendu.as_bytes() {
                constat
                    .controles
                    .push(format!("{nom}.sha512 : empreinte du ZIP conforme"));
            } else {
                constat.integrite(
                    "SCEAU_EXTERNE_INVALIDE",
                    "AR-9.3",
                    format!(
                        "{nom}.sha512 : empreinte ou nom différent du ZIP (archive modifiée ?)"
                    ),
                );
            }
        }
    }
    match &compagnons.sceau {
        None => constat.avertissements.push(format!(
            "{nom}.sig non fourni : signature du ZIP complet non vérifiée (archive autoportante vérifiée seulement)"
        )),
        Some(octets) => {
            let r = Sceau::depuis_canon(octets).and_then(|s| {
                if s.fichier != nom || s.manifeste_sha512 != manifeste_sha512 || s.mode != manifeste.mode() {
                    return Err(ErreurSceau::Invalide(
                        "sceau d'une autre archive (nom, manifeste ou mode différent)".to_owned(),
                    ));
                }
                s.verifier(zip, &cx)
            });
            controler_signature(&format!("{nom}.sig"), r, "SCEAU_EXTERNE_INVALIDE", &mut constat)?;
        }
    }
    controler_jeton(
        &format!("{nom}.tsr"),
        compagnons.jeton.as_deref(),
        &zip_sha512,
        false,
        &options.tsa_certificats,
        &mut constat,
    );
    controler_preuves(
        nom,
        &compagnons.preuves,
        &zip_sha512,
        &options.tsa_certificats,
        &mut constat,
    )?;

    rapport.anomalies_generales.extend(constat.anomalies);
    rapport.avertissements.extend(constat.avertissements);
    rapport.archive = Some(ResumeArchive {
        nom: nom.to_owned(),
        zip_sha512: zip_sha512.en_hex(),
        manifeste_sha512: manifeste_sha512.en_hex(),
        nature: manifeste.nature.clone(),
        exercice: (
            manifeste.exercice.0.en_texte(),
            manifeste.exercice.1.en_texte(),
        ),
        nb_entrees,
        merkle_racine: manifeste.merkle_racine_archive.en_hex(),
        retain_until: manifeste.retain_until.en_texte(),
        controles: constat.controles,
    });
    rapport.recalculer();
    Ok(rapport)
}

/// Vérifie le fichier ZIP `chemin` et ses compagnons s'ils sont à côté (sauf
/// `options.sans_compagnons`).
pub fn verifier_fichier_archive(
    chemin: &Path,
    options: &OptionsArchive,
) -> Result<Rapport, ErreurLecture> {
    let zip = std::fs::read(chemin).map_err(|erreur| ErreurLecture::Io {
        chemin: chemin.to_string_lossy().into_owned(),
        erreur,
    })?;
    let nom = chemin
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| ErreurLecture::Usage("chemin d'archive sans nom de fichier".to_owned()))?;
    let compagnons = if options.sans_compagnons {
        Compagnons::default()
    } else {
        Compagnons::a_cote_de(chemin)?
    };
    verifier_archive(&zip, &nom, &compagnons, options)
}
