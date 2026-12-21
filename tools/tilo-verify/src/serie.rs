// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vérification d'une **série** d'archives d'exercice (`tilo-verify dossier <répertoire>`,
//! archivage.md § 14.2) : chaque archive est vérifiée complètement ([`verifier_fichier_archive`]),
//! puis la série elle-même :
//!
//! - numérotation des archives sans trou à partir de 1 (`…-A-000001.zip`, AR § 6.1) ;
//! - même assujetti (SIREN) et même mode (réel ou école) ;
//! - chaînage `archive_precedente` (nom, SHA-512 du ZIP et du manifeste de l'archive de rang
//!   précédent ; aucune pour la première), AR § 8.3 ;
//! - exercices successifs sans chevauchement ;
//! - continuité par source : `seq_debut` = `seq_fin` + 1 et `prev_hash_entree` = `hash_sortie`
//!   de la dernière archive qui couvre la source, sans trou ni recouvrement ; une source nouvelle
//!   part de la genèse (`seq` 1), AR § 4.2 ;
//! - continuité du grand total perpétuel : `perpetuel_debut` d'une source = `perpetuel_fin` de
//!   ses derniers totaux de contrôle (CLAUDE.md règle 5).
//!
//! Code de sortie : le plus grave l'emporte (1 intégrité > 2 incomplet > 4 format > 3
//! avertissements > 0).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use serde::Serialize;
use tilo_fiscal::archive::{ManifesteArchiveV1, PerpetuelResume};
use tilo_fiscal::hachage::{Empreinte512, sha512};
use tilo_fiscal::numerotation::{Seq, SourceId};

use crate::archive::{OptionsArchive, chemins, verifier_fichier_archive};
use crate::lecture::ErreurLecture;
use crate::rapport::{AnomalieRapport, GRAVITE_INCOMPLET, GRAVITE_INTEGRITE, Rapport};
use crate::zip::lire_zip;

/// Résultat d'une archive de la série.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArchiveDeSerie {
    /// Nom du fichier ZIP.
    pub nom: String,
    /// Rang lu dans le nom (`…-A-000001.zip` : 1).
    pub rang: u32,
    /// Code de sortie de la vérification de l'archive seule.
    pub code_sortie: u8,
    /// Rapport complet (absent si l'archive n'a pas pu être lue).
    pub rapport: Option<Rapport>,
    /// Erreur de lecture, le cas échéant.
    pub erreur: Option<String>,
}

/// Rapport d'une série d'archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RapportSerie {
    /// Nom de l'outil.
    pub outil: &'static str,
    /// Version de l'outil.
    pub version: &'static str,
    /// Code de sortie global.
    pub code_sortie: u8,
    /// Archives, par rang croissant.
    pub archives: Vec<ArchiveDeSerie>,
    /// Contrôles de série effectués.
    pub controles: Vec<String>,
    /// Anomalies de série.
    pub anomalies: Vec<AnomalieRapport>,
    /// Avertissements de série.
    pub avertissements: Vec<String>,
}

/// Rang de gravité d'un code de sortie (plus grand = plus grave).
const fn gravite(code: u8) -> u8 {
    match code {
        0 => 0,
        3 => 1,
        4 => 2,
        2 => 3,
        1 => 4,
        _ => 5,
    }
}

/// Le plus grave de deux codes de sortie.
#[must_use]
pub const fn plus_grave(a: u8, b: u8) -> u8 {
    if gravite(b) > gravite(a) { b } else { a }
}

fn anomalie(
    code: &'static str,
    invariant: &'static str,
    gravite: &'static str,
    message: String,
) -> AnomalieRapport {
    AnomalieRapport {
        code,
        invariant,
        message,
        index: None,
        seq: None,
        position: None,
        type_enr: None,
        gravite,
    }
}

/// Rang d'une archive d'exercice d'après son nom (`[ecole-]archive-<siren>-<exercice>-A-<rang>.zip`).
#[must_use]
pub fn rang_archive(nom: &str) -> Option<u32> {
    let base = nom.strip_suffix(".zip")?;
    if !(base.starts_with("archive-") || base.starts_with("ecole-archive-")) {
        return None;
    }
    let (reste, rang) = base.rsplit_once('-')?;
    (reste.ends_with("-A") && rang.len() == 6 && rang.bytes().all(|b| b.is_ascii_digit()))
        .then(|| rang.parse().ok())
        .flatten()
}

struct Lue {
    nom: String,
    rang: u32,
    zip_sha512: Empreinte512,
    manifeste_sha512: Empreinte512,
    manifeste: ManifesteArchiveV1,
}

fn lire_manifeste(
    chemin: &Path,
) -> Result<(Empreinte512, Empreinte512, ManifesteArchiveV1), String> {
    let zip = std::fs::read(chemin).map_err(|e| e.to_string())?;
    let entrees = lire_zip(&zip).map_err(|e| e.to_string())?;
    let m = entrees
        .iter()
        .find(|e| e.chemin == chemins::MANIFESTE)
        .ok_or_else(|| "manifeste absent".to_owned())?;
    let manifeste = ManifesteArchiveV1::depuis_canon(&m.contenu).map_err(|e| e.to_string())?;
    Ok((sha512(&zip), sha512(&m.contenu), manifeste))
}

/// Vérifie les archives d'exercice du répertoire `dossier` (fichiers `*-A-<rang>.zip` et leurs
/// compagnons) et leur enchaînement.
#[allow(clippy::too_many_lines)]
pub fn verifier_dossier(
    dossier: &Path,
    options: &OptionsArchive,
) -> Result<RapportSerie, ErreurLecture> {
    let lecture = std::fs::read_dir(dossier).map_err(|erreur| ErreurLecture::Io {
        chemin: dossier.to_string_lossy().into_owned(),
        erreur,
    })?;
    let mut noms: Vec<(u32, String)> = lecture
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            rang_archive(&n).map(|r| (r, n))
        })
        .collect();
    noms.sort();
    if noms.is_empty() {
        return Err(ErreurLecture::Incomplet(format!(
            "aucune archive d'exercice (*-A-<rang>.zip) dans {}",
            dossier.display()
        )));
    }
    let mut r = RapportSerie {
        outil: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        code_sortie: 0,
        archives: Vec::new(),
        controles: Vec::new(),
        anomalies: Vec::new(),
        avertissements: Vec::new(),
    };
    let mut lues: Vec<Lue> = Vec::new();
    for (rang, nom) in &noms {
        let chemin = dossier.join(nom);
        let (code_sortie, rapport, erreur) = match verifier_fichier_archive(&chemin, options) {
            Ok(rapport) => (rapport.code_sortie, Some(rapport), None),
            Err(e) => (e.code_sortie(), None, Some(e.to_string())),
        };
        r.archives.push(ArchiveDeSerie {
            nom: nom.clone(),
            rang: *rang,
            code_sortie,
            rapport,
            erreur,
        });
        match lire_manifeste(&chemin) {
            Ok((zip_sha512, manifeste_sha512, manifeste)) => lues.push(Lue {
                nom: nom.clone(),
                rang: *rang,
                zip_sha512,
                manifeste_sha512,
                manifeste,
            }),
            Err(e) => r.anomalies.push(anomalie(
                "SERIE_ARCHIVE_ILLISIBLE",
                "AR-14.2",
                GRAVITE_INCOMPLET,
                format!("{nom} : manifeste illisible, archive exclue des contrôles de série : {e}"),
            )),
        }
    }

    // Numérotation sans trou à partir de 1.
    let mut attendu = 1u32;
    for (rang, nom) in &noms {
        if *rang != attendu {
            r.anomalies.push(anomalie(
                if *rang < attendu {
                    "SERIE_DOUBLON"
                } else {
                    "SERIE_TROU"
                },
                "AR-6.1",
                if *rang < attendu {
                    GRAVITE_INTEGRITE
                } else {
                    GRAVITE_INCOMPLET
                },
                format!("{nom} : rang {rang} alors que le rang {attendu} est attendu"),
            ));
        }
        attendu = rang.saturating_add(1);
    }

    // Enchaînement des manifestes.
    let mut fin_par_source: BTreeMap<SourceId, (Seq, Empreinte512, String)> = BTreeMap::new();
    let mut perpetuels: BTreeMap<SourceId, (PerpetuelResume, String)> = BTreeMap::new();
    let mut precedente: Option<&Lue> = None;
    for a in &lues {
        let m = &a.manifeste;
        if let Some(p) = precedente {
            if m.siren != p.manifeste.siren || m.ecole != p.manifeste.ecole {
                r.anomalies.push(anomalie(
                    "SERIE_HETEROGENE",
                    "AR-6.1",
                    GRAVITE_INTEGRITE,
                    format!("{} : SIREN ou mode différent de {}", a.nom, p.nom),
                ));
            }
            if m.exercice.0 <= p.manifeste.exercice.1 {
                r.anomalies.push(anomalie(
                    "SERIE_EXERCICES",
                    "AR-4.1",
                    GRAVITE_INTEGRITE,
                    format!(
                        "{} : exercice du {} chevauchant ou précédant celui de {}",
                        a.nom,
                        m.exercice.0.en_texte(),
                        p.nom
                    ),
                ));
            }
        }
        // Chaînage archive_precedente (rang précédent seulement s'il est le prédécesseur direct).
        let predecesseur = precedente.filter(|p| p.rang.checked_add(1) == Some(a.rang));
        match (&m.archive_precedente, predecesseur) {
            (None, None) if a.rang == 1 => {}
            (Some(cite), Some(p)) => {
                if cite.nom != p.nom
                    || cite.zip_sha512 != p.zip_sha512
                    || cite.manifeste_sha512 != p.manifeste_sha512
                {
                    r.anomalies.push(anomalie(
                        "SERIE_CHAINAGE",
                        "AR-8.3",
                        GRAVITE_INTEGRITE,
                        format!(
                            "{} : archive précédente citée ({}) différente de {} (nom, SHA-512 du ZIP ou du manifeste)",
                            a.nom, cite.nom, p.nom
                        ),
                    ));
                }
            }
            (None, _) => r.anomalies.push(anomalie(
                "SERIE_CHAINAGE",
                "AR-8.3",
                GRAVITE_INTEGRITE,
                format!("{} : rang {} sans archive précédente citée", a.nom, a.rang),
            )),
            (Some(cite), None) => r.anomalies.push(anomalie(
                "SERIE_CHAINAGE",
                "AR-8.3",
                if a.rang == 1 {
                    GRAVITE_INTEGRITE
                } else {
                    GRAVITE_INCOMPLET
                },
                format!(
                    "{} : archive précédente citée {} absente du répertoire ou de rang non contigu",
                    a.nom, cite.nom
                ),
            )),
        }
        // Continuité par source.
        for c in &m.couverture {
            match fin_par_source.get(&c.source_id) {
                Some((fin, hash, de)) => {
                    if fin.succ().ok() != Some(c.seq_debut) || *hash != c.prev_hash_entree {
                        r.anomalies.push(anomalie(
                            if c.seq_debut <= *fin { "SERIE_RECOUVREMENT" } else { "SERIE_CONTINUITE" },
                            "AR-4.2",
                            GRAVITE_INTEGRITE,
                            format!(
                                "{} : {} commence à seq {} alors que {de} s'arrête à seq {fin} (hash de sortie attendu en entrée)",
                                a.nom, c.source_id, c.seq_debut
                            ),
                        ));
                    }
                }
                None if c.seq_debut.get() != 1 => r.anomalies.push(anomalie(
                    "SERIE_CONTINUITE",
                    "AR-4.2",
                    GRAVITE_INCOMPLET,
                    format!(
                        "{} : {} commence à seq {} sans archive antérieure de la série qui la couvre",
                        a.nom, c.source_id, c.seq_debut
                    ),
                )),
                None => {}
            }
            fin_par_source.insert(
                c.source_id.clone(),
                (c.seq_fin, c.hash_sortie, a.nom.clone()),
            );
        }
        // Continuité du grand total perpétuel.
        for t in &m.totaux_par_source {
            if let Some((fin, de)) = perpetuels.get(&t.source_id)
                && *fin != t.perpetuel_debut
            {
                r.anomalies.push(anomalie(
                    "SERIE_PERPETUEL",
                    "CLAUDE.md-5 (INV-CLO-04)",
                    GRAVITE_INTEGRITE,
                    format!(
                        "{} : perpétuel de début de {} ({} TTC) différent du perpétuel de fin de {de} ({} TTC)",
                        a.nom, t.source_id, t.perpetuel_debut.ttc, fin.ttc
                    ),
                ));
            }
            perpetuels.insert(t.source_id.clone(), (t.perpetuel_fin, a.nom.clone()));
        }
        precedente = Some(a);
    }
    r.controles.push(format!(
        "{} archive(s) d'exercice vérifiée(s) une à une",
        r.archives.len()
    ));
    r.controles.push(format!(
        "série : numérotation, chaînage archive_precedente, exercices, continuité de {} source(s) et du grand total perpétuel de {} source(s)",
        fin_par_source.len(),
        perpetuels.len()
    ));
    let mut code = r
        .archives
        .iter()
        .fold(0u8, |c, a| plus_grave(c, a.code_sortie));
    for a in &r.anomalies {
        code = plus_grave(code, if a.gravite == GRAVITE_INTEGRITE { 1 } else { 2 });
    }
    if !r.avertissements.is_empty() {
        code = plus_grave(code, 3);
    }
    r.code_sortie = code;
    Ok(r)
}

impl RapportSerie {
    /// Rendu JSON (indenté).
    pub fn en_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Rendu texte en français : résumé par archive, rapports des archives non conformes,
    /// contrôles et anomalies de série.
    #[must_use]
    pub fn en_texte(&self) -> String {
        let mut t = String::new();
        // L'écriture dans une String ne peut pas échouer : les résultats sont ignorés.
        let _ = writeln!(
            t,
            "{} {} — vérification d'une série d'archives d'exercice",
            self.outil, self.version
        );
        let _ = writeln!(t);
        for a in &self.archives {
            let _ = writeln!(
                t,
                "Archive n° {} : {} — code {}",
                a.rang, a.nom, a.code_sortie
            );
            if let Some(e) = &a.erreur {
                let _ = writeln!(t, "  erreur : {e}");
            }
        }
        for a in self.archives.iter().filter(|a| a.code_sortie != 0) {
            if let Some(rapport) = &a.rapport {
                let _ = writeln!(t);
                let _ = writeln!(t, "--- Rapport de {} ---", a.nom);
                t.push_str(&rapport.en_texte());
            }
        }
        let _ = writeln!(t);
        let _ = writeln!(t, "Contrôles de série :");
        for c in &self.controles {
            let _ = writeln!(t, "  - {c}");
        }
        if !self.anomalies.is_empty() {
            let _ = writeln!(t, "Anomalies de série : {}", self.anomalies.len());
            for a in &self.anomalies {
                let incomplet = if a.gravite == GRAVITE_INCOMPLET {
                    " (INCOMPLET)"
                } else {
                    ""
                };
                let _ = writeln!(
                    t,
                    "  - [{}] {}{incomplet} : {}",
                    a.invariant, a.code, a.message
                );
            }
        }
        for a in &self.avertissements {
            let _ = writeln!(t, "  avertissement : {a}");
        }
        let _ = writeln!(t);
        let _ = writeln!(
            t,
            "RÉSULTAT GLOBAL : {}",
            match self.code_sortie {
                0 => "SÉRIE CONFORME",
                1 => "ANOMALIES DÉTECTÉES",
                2 => "SÉRIE INCOMPLÈTE",
                3 => "SÉRIE CONFORME, AVEC AVERTISSEMENTS",
                4 => "FORMAT NON PRIS EN CHARGE",
                _ => "ERREUR",
            }
        );
        let _ = writeln!(t, "Code de sortie : {}", self.code_sortie);
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rangs_et_gravites() {
        assert_eq!(rang_archive("archive-123456789-2027-A-000001.zip"), Some(1));
        assert_eq!(
            rang_archive("ecole-archive-123456789-202707-202806-A-000012.zip"),
            Some(12)
        );
        assert_eq!(rang_archive("archive-123456789-2027-M01-000001.zip"), None);
        assert_eq!(rang_archive("archive-123456789-2027-A-1.zip"), None);
        assert_eq!(
            rang_archive("archive-123456789-2027-A-000001.zip.sig"),
            None
        );
        assert_eq!(plus_grave(3, 2), 2);
        assert_eq!(plus_grave(1, 2), 1);
        assert_eq!(plus_grave(0, 4), 4);
        assert_eq!(plus_grave(4, 3), 4);
    }
}
