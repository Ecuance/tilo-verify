// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Rapport de vérification : structure sérialisable (option `--json`) et rendu texte en
//! français (archivage.md § 14.3). Chaque anomalie porte un code stable, l'invariant ou
//! l'exigence concerné (INV-INALT-*, LEG-SECU) et sa localisation (fichier, ligne, `seq`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;
use tilo_fiscal::chaine::NatureAnomalie;
use tilo_fiscal::hachage::Empreinte512;
use tilo_fiscal::numerotation::Seq;

use crate::lecture::Position;

/// Gravité d'une anomalie : falsification ou corruption (code de sortie 1).
pub const GRAVITE_INTEGRITE: &str = "INTEGRITE";
/// Gravité d'une anomalie : élément nécessaire absent de l'export (code de sortie 2).
pub const GRAVITE_INCOMPLET: &str = "INCOMPLET";

/// Verdict global (archivage.md § 14.4 ; le plus grave l'emporte : 1 > 2 > 3 > 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    /// Conforme : aucune anomalie ni avertissement (code de sortie 0).
    Integre,
    /// Au moins une anomalie d'intégrité (code de sortie 1).
    Anomalies,
    /// Incomplet ou discontinu : élément nécessaire absent, sans anomalie d'intégrité (code 2).
    Incomplet,
    /// Conforme avec avertissements : ancre externe ou tête attendue non fournie… (code 3).
    AvecAvertissements,
}

impl Verdict {
    /// Code de sortie du verdict (archivage.md § 14.4).
    #[must_use]
    pub const fn code_sortie(self) -> u8 {
        match self {
            Verdict::Integre => 0,
            Verdict::Anomalies => 1,
            Verdict::Incomplet => 2,
            Verdict::AvecAvertissements => 3,
        }
    }
}

/// Compteurs des contrôles d'un type d'enregistrement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CompteRapport {
    /// Enregistrements examinés.
    pub examines: u64,
    /// Anomalies métier rattachées au type.
    pub anomalies: u64,
}

/// Pièces isolées (enregistrements d'autres chaînes cités par l'export).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RapportPieces {
    /// Nombre de pièces lues.
    pub nb_pieces: usize,
    /// Anomalies des pièces (vérification individuelle et contrôles métier).
    pub anomalies: Vec<AnomalieRapport>,
}

/// Tête de chaîne (position et hash hexadécimal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tete {
    /// Position.
    pub seq: u64,
    /// Hash SHA-512 en hexadécimal minuscule.
    pub hash: String,
}

impl Tete {
    /// Construit depuis une position et une empreinte.
    #[must_use]
    pub fn depuis(seq: Seq, hash: &Empreinte512) -> Self {
        Tete {
            seq: seq.get(),
            hash: hash.en_hex(),
        }
    }
}

/// Une anomalie localisée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnomalieRapport {
    /// Code stable (ex. `HASH_INCORRECT`).
    pub code: &'static str,
    /// Invariant ou exigence concerné.
    pub invariant: &'static str,
    /// Description en français.
    pub message: String,
    /// Indice dans la suite des enregistrements de la source (longueur = fin de chaîne).
    pub index: Option<usize>,
    /// `seq` déclaré par l'enregistrement.
    pub seq: Option<u64>,
    /// Fichier et ligne, si l'anomalie porte sur une ligne précise.
    pub position: Option<Position>,
    /// Type de l'enregistrement en cause, s'il est connu.
    pub type_enr: Option<String>,
    /// Gravité : `INTEGRITE` (code 1) ou `INCOMPLET` (code 2).
    pub gravite: &'static str,
}

/// Rapport d'une source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RapportSource {
    /// Source.
    pub source_id: String,
    /// Départ : `"genese"` ou `"reprise"`.
    pub depart: &'static str,
    /// Position de reprise, si départ en reprise.
    pub reprise_seq: Option<u64>,
    /// Nombre d'enregistrements examinés.
    pub nb_enregistrements: usize,
    /// Tête recalculée.
    pub tete: Option<Tete>,
    /// Tête attendue fournie (détection de troncature, INV-INALT-10).
    pub tete_attendue: Option<Tete>,
    /// Anomalies, dans l'ordre de la chaîne.
    pub anomalies: Vec<AnomalieRapport>,
}

/// Rapport complet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rapport {
    /// Nom de l'outil.
    pub outil: &'static str,
    /// Version de l'outil.
    pub version: &'static str,
    /// Verdict global.
    pub verdict: Verdict,
    /// Code de sortie correspondant (archivage.md § 14.4).
    pub code_sortie: u8,
    /// Nombre total d'anomalies.
    pub nb_anomalies: usize,
    /// Implémentations cryptographiques utilisées.
    pub implementations: &'static str,
    /// Politiques connues de l'outil.
    pub politiques: Vec<String>,
    /// Nombre de clés publiques du trousseau.
    pub nb_cles: usize,
    /// Ancre de confiance externe fournie (`--ancre`).
    pub ancre_fournie: bool,
    /// Nombre de jeux de référentiel lus.
    pub nb_jeux: usize,
    /// Contrôles métier par type d'enregistrement.
    pub controles_par_type: BTreeMap<String, CompteRapport>,
    /// Rapports par source (triés par identifiant).
    pub sources: Vec<RapportSource>,
    /// Pièces isolées.
    pub pieces: RapportPieces,
    /// Anomalies hors chaîne (signatures sans enregistrement, clés hors ancre, jeux…).
    pub anomalies_generales: Vec<AnomalieRapport>,
    /// Avertissements (n'affectent pas le verdict).
    pub avertissements: Vec<String>,
    /// Manifeste de l'export (`manifeste.json`), s'il est présent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifeste_export: Option<ResumeManifeste>,
    /// Résumé de l'archive vérifiée (commande `archive`), absent pour un export.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<ResumeArchive>,
}

/// Manifeste d'un export de contrôle (F-FIS-13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResumeManifeste {
    /// SHA-512 de `manifeste.json`, à rapprocher du `manifeste_sha512` de l'enregistrement
    /// `EXPORT` qui atteste cet export (inscrit après l'instantané : visible dans les exports
    /// suivants et dans l'archive).
    pub sha512: String,
    /// Fichiers listés.
    pub nb_fichiers: usize,
}

/// Résumé d'une archive `FR-TILO-ARCHIVE/1` vérifiée (archivage.md § 14.2, § 14.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResumeArchive {
    /// Nom du fichier ZIP.
    pub nom: String,
    /// SHA-512 du ZIP.
    pub zip_sha512: String,
    /// SHA-512 du manifeste.
    pub manifeste_sha512: String,
    /// Nature (`A`, `M01`…).
    pub nature: String,
    /// Exercice (début, fin).
    pub exercice: (String, String),
    /// Nombre d'entrées du ZIP.
    pub nb_entrees: usize,
    /// Racine de Merkle de l'archive.
    pub merkle_racine: String,
    /// Fin de rétention déclarée.
    pub retain_until: String,
    /// Contrôles effectués, en français (un par ligne).
    pub controles: Vec<String>,
}

impl Rapport {
    /// Recalcule le nombre d'anomalies, le verdict et le code de sortie après l'ajout d'anomalies
    /// ou d'avertissements (le plus grave l'emporte : 1 > 2 > 3 > 0).
    pub fn recalculer(&mut self) {
        let toutes = || {
            self.sources
                .iter()
                .flat_map(|s| s.anomalies.iter())
                .chain(self.pieces.anomalies.iter())
                .chain(self.anomalies_generales.iter())
        };
        let nb_anomalies = toutes().count();
        let nb_integrite = toutes().filter(|a| a.gravite == GRAVITE_INTEGRITE).count();
        let verdict = if nb_integrite > 0 {
            Verdict::Anomalies
        } else if nb_anomalies > 0 {
            Verdict::Incomplet
        } else if self.avertissements.is_empty() {
            Verdict::Integre
        } else {
            Verdict::AvecAvertissements
        };
        self.nb_anomalies = nb_anomalies;
        self.verdict = verdict;
        self.code_sortie = verdict.code_sortie();
    }

    /// Code de sortie : 0 conforme, 1 anomalie d'intégrité, 2 incomplet, 3 avec avertissements.
    #[must_use]
    pub const fn code_sortie(&self) -> u8 {
        self.code_sortie
    }

    /// Rendu JSON (indenté).
    pub fn en_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Rendu texte en français.
    #[must_use]
    pub fn en_texte(&self) -> String {
        let mut t = String::new();
        // L'écriture dans une String ne peut pas échouer : les résultats sont ignorés.
        let _ = writeln!(
            t,
            "{} {} — vérification d'intégrité des chaînes fiscales",
            self.outil, self.version
        );
        let _ = writeln!(t, "Signatures vérifiées par : {}", self.implementations);
        let _ = writeln!(t, "Politiques connues : {}", self.politiques.join(", "));
        let _ = writeln!(
            t,
            "Clés publiques du trousseau : {} (ancre de confiance externe : {})",
            self.nb_cles,
            if self.ancre_fournie {
                "fournie"
            } else {
                "non fournie"
            }
        );
        if let Some(m) = &self.manifeste_export {
            let _ = writeln!(
                t,
                "Manifeste de l'export : {} fichier(s), SHA-512 {}",
                m.nb_fichiers, m.sha512
            );
            let _ = writeln!(
                t,
                "  (à rapprocher du manifeste_sha512 de l'enregistrement EXPORT qui atteste cet export, inscrit après l'instantané : visible dans les exports suivants et dans l'archive)"
            );
        }
        if let Some(a) = &self.archive {
            let _ = writeln!(t);
            let _ = writeln!(t, "Archive {} (nature {})", a.nom, a.nature);
            let _ = writeln!(t, "  Exercice : du {} au {}", a.exercice.0, a.exercice.1);
            let _ = writeln!(t, "  SHA-512 du ZIP : {}", a.zip_sha512);
            let _ = writeln!(t, "  SHA-512 du manifeste : {}", a.manifeste_sha512);
            let _ = writeln!(t, "  Racine de Merkle : {}", a.merkle_racine);
            let _ = writeln!(t, "  Entrées du ZIP : {}", a.nb_entrees);
            let _ = writeln!(t, "  Conservation jusqu'au : {}", a.retain_until);
            for c in &a.controles {
                let _ = writeln!(t, "  - {c}");
            }
        }
        if !self.controles_par_type.is_empty() {
            let _ = writeln!(t);
            let _ = writeln!(t, "Contrôles par type d'enregistrement :");
            for (type_enr, c) in &self.controles_par_type {
                let _ = writeln!(
                    t,
                    "  {type_enr:<20} examinés : {:>6}   anomalies : {}",
                    c.examines, c.anomalies
                );
            }
        }
        for s in &self.sources {
            let _ = writeln!(t);
            let depart = match s.reprise_seq {
                Some(seq) => format!("reprise après seq {seq}"),
                None => "genèse".to_owned(),
            };
            let _ = writeln!(t, "Source {} (départ : {depart})", s.source_id);
            let _ = writeln!(t, "  Enregistrements examinés : {}", s.nb_enregistrements);
            match &s.tete {
                Some(tete) => {
                    let _ = writeln!(
                        t,
                        "  Tête recalculée : seq {}, hash {}",
                        tete.seq, tete.hash
                    );
                }
                None => {
                    let _ = writeln!(t, "  Tête recalculée : aucune (chaîne vide)");
                }
            }
            match &s.tete_attendue {
                Some(a) => {
                    let _ = writeln!(t, "  Tête attendue : seq {}, hash {}", a.seq, a.hash);
                }
                None => {
                    let _ = writeln!(
                        t,
                        "  Tête attendue : non fournie (troncature de fin non détectable)"
                    );
                }
            }
            if s.anomalies.is_empty() {
                let _ = writeln!(t, "  Résultat : INTÈGRE");
            } else {
                let _ = writeln!(t, "  Résultat : {} ANOMALIE(S)", s.anomalies.len());
                for a in &s.anomalies {
                    let _ = writeln!(t, "    - {}", ligne_anomalie(a, s.nb_enregistrements));
                }
            }
        }
        if self.pieces.nb_pieces > 0 {
            let _ = writeln!(t);
            let _ = writeln!(
                t,
                "Pièces isolées : {} (enregistrements d'autres chaînes cités par l'export)",
                self.pieces.nb_pieces
            );
            if self.pieces.anomalies.is_empty() {
                let _ = writeln!(t, "  Résultat : INTÈGRES");
            }
            for a in &self.pieces.anomalies {
                let _ = writeln!(t, "  - {}", ligne_anomalie(a, usize::MAX));
            }
        }
        if !self.anomalies_generales.is_empty() {
            let _ = writeln!(t);
            let _ = writeln!(
                t,
                "Anomalies hors chaîne : {}",
                self.anomalies_generales.len()
            );
            for a in &self.anomalies_generales {
                let _ = writeln!(t, "  - {}", ligne_anomalie(a, usize::MAX));
            }
        }
        if !self.avertissements.is_empty() {
            let _ = writeln!(t);
            let _ = writeln!(t, "Avertissements :");
            for a in &self.avertissements {
                let _ = writeln!(t, "  - {a}");
            }
        }
        let _ = writeln!(t);
        match self.verdict {
            Verdict::Integre => {
                let _ = writeln!(t, "RÉSULTAT GLOBAL : CHAÎNES INTÈGRES (aucune anomalie)");
            }
            Verdict::AvecAvertissements => {
                let _ = writeln!(
                    t,
                    "RÉSULTAT GLOBAL : CHAÎNES INTÈGRES, AVEC AVERTISSEMENTS ({})",
                    self.avertissements.len()
                );
            }
            Verdict::Incomplet => {
                let _ = writeln!(
                    t,
                    "RÉSULTAT GLOBAL : EXPORT INCOMPLET ({} élément(s) manquant(s), aucune anomalie d'intégrité)",
                    self.nb_anomalies
                );
            }
            Verdict::Anomalies => {
                let _ = writeln!(
                    t,
                    "RÉSULTAT GLOBAL : ANOMALIES DÉTECTÉES ({})",
                    self.nb_anomalies
                );
            }
        }
        let _ = writeln!(t, "Code de sortie : {}", self.code_sortie);
        t
    }
}

fn ligne_anomalie(a: &AnomalieRapport, longueur: usize) -> String {
    let lieu = match (&a.position, a.seq, a.index) {
        (Some(p), Some(seq), _) => format!("seq {seq} ({}, ligne {})", p.fichier, p.ligne),
        (Some(p), None, _) => format!("{}, ligne {}", p.fichier, p.ligne),
        (None, _, Some(i)) if i >= longueur => "fin de chaîne".to_owned(),
        (None, Some(seq), _) => format!("seq {seq}"),
        (None, None, _) => "source".to_owned(),
    };
    let type_enr = a
        .type_enr
        .as_deref()
        .map_or_else(String::new, |t| format!(" {t}"));
    let gravite = if a.gravite == GRAVITE_INCOMPLET {
        " (INCOMPLET)"
    } else {
        ""
    };
    format!(
        "{lieu}{type_enr} [{}] {}{gravite} : {}",
        a.invariant, a.code, a.message
    )
}

/// Code stable d'une nature d'anomalie de `tilo-fiscal`.
#[must_use]
pub const fn code_nature(nature: &NatureAnomalie) -> &'static str {
    match nature {
        NatureAnomalie::SourceIncorrecte { .. } => "SOURCE_INCORRECTE",
        NatureAnomalie::SequenceNonContigue { .. } => "SEQUENCE_NON_CONTIGUE",
        NatureAnomalie::ChainageRompu => "CHAINAGE_ROMPU",
        NatureAnomalie::HashIncorrect => "HASH_INCORRECT",
        NatureAnomalie::HashAlgNonAdmis { .. } => "HASH_ALG_NON_ADMIS",
        NatureAnomalie::CanonVNonAdmise { .. } => "CANON_V_NON_ADMISE",
        NatureAnomalie::CanonInvalide { .. } => "CANON_INVALIDE",
        NatureAnomalie::NumDocNonContigu { .. } => "NUM_DOC_NON_CONTIGU",
        NatureAnomalie::PrevTypeHashIncorrect { .. } => "PREV_TYPE_HASH_INCORRECT",
        NatureAnomalie::PolitiqueInconnue { .. } => "POLITIQUE_INCONNUE",
        NatureAnomalie::PolitiqueRetrogradee { .. } => "POLITIQUE_RETROGRADEE",
        NatureAnomalie::PolitiqueModeIncoherent { .. } => "POLITIQUE_MODE_INCOHERENT",
        NatureAnomalie::SignatureManquante { .. } => "SIGNATURE_MANQUANTE",
        NatureAnomalie::SignatureInvalide { .. } => "SIGNATURE_INVALIDE",
        NatureAnomalie::AlgorithmeNonAccepte { .. } => "ALGORITHME_NON_ACCEPTE",
        NatureAnomalie::CleInconnue { .. } => "CLE_INCONNUE",
        NatureAnomalie::CleNonAutorisee { .. } => "CLE_NON_AUTORISEE",
        NatureAnomalie::VerificateurAbsent { .. } => "VERIFICATEUR_ABSENT",
        NatureAnomalie::JetNonConforme { .. } => "JET_NON_CONFORME",
        NatureAnomalie::VersionNonJustifiee { .. } => "VERSION_NON_JUSTIFIEE",
        NatureAnomalie::HorodatageRecule { .. } => "HORODATAGE_RECULE",
        NatureAnomalie::TeteInattendue { .. } => "TETE_INATTENDUE",
    }
}
