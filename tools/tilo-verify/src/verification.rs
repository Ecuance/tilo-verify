// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Orchestration de la vérification d'un export, source par source.
//!
//! 1. Pour chaque source déclarée : [`verifier_chaine`] depuis la genèse (ou la reprise), avec la
//!    tête attendue si elle est fournie (INV-INALT-10, troncature), puis [`verifier_journal`] sur
//!    les événements JET (INV-INALT-09, INV-INALT-14).
//! 2. Chaque pièce isolée (enregistrement d'une autre chaîne cité par l'export) est vérifiée seule :
//!    hash, canon, signatures et politique, à partir de son propre en-tête.
//! 3. Contrôles métier par type ([`tilo_fiscal::controle::controler`]) : tickets, cumul des
//!    corrections, recalcul des clôtures et du grand total perpétuel, sessions et espèces,
//!    impressions et duplicatas, miroirs JET, référentiel, accusés, archives.
//! 4. Ancre de confiance externe : chaque clé du trousseau doit y figurer (archivage.md § 14.1).
//!
//! Aucune correction automatique : tout écart est rapporté (CLAUDE.md règle 1).

use std::collections::BTreeMap;

use tilo_fiscal::chaine::{
    ContexteVerification, EnregistrementScelle, EtatChaine, TeteAttendue, verifier_chaine,
};
use tilo_fiscal::controle::{ChaineControlee, EntreeControle, GraviteControle, controler};
use tilo_fiscal::hachage::Empreinte512;
use tilo_fiscal::jet::verifier_journal;
use tilo_fiscal::numerotation::{NumDoc, Seq, SourceId};
use tilo_fiscal::signature::{Verificateur, verificateurs_croises};

use crate::lecture::{ChaineLue, ErreurLecture, Export, Position};
use crate::rapport::{
    AnomalieRapport, CompteRapport, GRAVITE_INCOMPLET, GRAVITE_INTEGRITE, Rapport, RapportPieces,
    RapportSource, ResumeManifeste, Tete, Verdict, code_nature,
};

/// Options de vérification.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Têtes attendues données en ligne de commande (prioritaires sur `sources.json`).
    pub tetes: BTreeMap<SourceId, TeteAttendue>,
    /// Exiger une tête attendue pour chaque source (sinon : entrée incomplète, code 2).
    pub exiger_tete: bool,
}

/// Implémentations utilisées, pour le rapport.
/// Construit seul (sans la fonctionnalité `aws-lc` de `tilo-fiscal`), l'outil vérifie avec
/// RustCrypto seul, indépendamment de l'implémentation qui a produit les preuves.
pub const IMPLEMENTATIONS: &str = tilo_fiscal::signature::IMPLEMENTATIONS_VERIFICATION;

fn anomalie_chaine(
    a: tilo_fiscal::chaine::Anomalie,
    positions: &[Position],
    type_enr: Option<String>,
) -> AnomalieRapport {
    AnomalieRapport {
        code: code_nature(&a.nature),
        invariant: a.nature.invariant(),
        message: a.nature.to_string(),
        index: Some(a.index),
        seq: a.seq,
        position: positions.get(a.index).cloned(),
        type_enr,
        gravite: GRAVITE_INTEGRITE,
    }
}

/// État de départ d'une pièce isolée, déduit de son propre en-tête (`prev_hash`, `num_doc`,
/// `prev_type_hash`) : la pièce est vérifiée comme un segment d'un seul enregistrement.
fn depart_piece(e: &EnregistrementScelle) -> EtatChaine {
    let h = &e.en_tete;
    let precedent = h
        .seq
        .get()
        .checked_sub(1)
        .and_then(|s| Seq::depuis_lecture(s).ok());
    let Some(precedent) = precedent else {
        return EtatChaine::depuis_genese(h.source_id.clone(), h.prev_hash);
    };
    let mut par_type = BTreeMap::new();
    if let (Some(hash), Some(n)) = (
        h.prev_type_hash,
        h.num_doc
            .get()
            .checked_sub(1)
            .and_then(|n| NumDoc::depuis_lecture(n).ok()),
    ) {
        par_type.insert(h.type_enr.clone(), (n, hash));
    }
    EtatChaine::reprise(
        h.source_id.clone(),
        h.prev_hash,
        (precedent, h.prev_hash),
        par_type,
        None,
    )
}

/// Vérifie un export lu. Erreur seulement pour une entrée incomplète (tête exigée absente) ou
/// un argument incohérent (tête donnée pour une source inconnue).
pub fn verifier_export(export: &Export, options: &Options) -> Result<Rapport, ErreurLecture> {
    verifier_export_avec(export, options, &[])
}

/// Comme [`verifier_export`], en déclarant des archives (SHA-512 du ZIP) dont la couverture
/// est vérifiée ailleurs : l'archive précédente citée par le manifeste d'une archive d'exercice
/// (AR § 8.3 ; [`tilo_fiscal::controle::EntreeControle::archives_verifiees_ailleurs`]).
#[allow(clippy::too_many_lines)]
pub fn verifier_export_avec(
    export: &Export,
    options: &Options,
    archives_verifiees_ailleurs: &[Empreinte512],
) -> Result<Rapport, ErreurLecture> {
    if let Some(inconnue) = options
        .tetes
        .keys()
        .find(|s| !export.sources.contains_key(*s))
    {
        return Err(ErreurLecture::Usage(format!(
            "--tete : source {inconnue} non déclarée dans sources.json"
        )));
    }
    let croises = verificateurs_croises();
    let verificateurs: Vec<&dyn Verificateur> =
        croises.iter().map(|v| v as &dyn Verificateur).collect();
    let contexte = ContexteVerification {
        politiques: &export.politiques,
        trousseau: &export.trousseau,
        verificateurs: &verificateurs,
    };
    let vide = ChaineLue::default();
    let mut sources = Vec::new();
    let mut avertissements = Vec::new();

    for (source_id, declaree) in &export.sources {
        let tete_attendue = options
            .tetes
            .get(source_id)
            .copied()
            .or(declaree.tete_attendue);
        if tete_attendue.is_none() {
            if options.exiger_tete {
                return Err(ErreurLecture::Incomplet(format!(
                    "--exiger-tete : aucune tête attendue pour la source {source_id} (sources.json ou --tete)"
                )));
            }
            avertissements.push(format!(
                "source {source_id} : tête attendue non fournie, une troncature de fin de chaîne ne peut pas être détectée"
            ));
        }
        let chaine = export.chaines.get(source_id).unwrap_or(&vide);
        let mut anomalies = Vec::new();
        if chaine.enregistrements.is_empty() {
            anomalies.push(AnomalieRapport {
                code: "SOURCE_SANS_ENREGISTREMENT",
                invariant: "AR-14.4",
                message: "source déclarée mais aucun enregistrement lu (entrée incomplète)"
                    .to_owned(),
                index: None,
                seq: None,
                position: None,
                type_enr: None,
                gravite: GRAVITE_INCOMPLET,
            });
        }
        if let Some((declaree_h, recalculee)) = &declaree.genese_incoherente {
            anomalies.push(AnomalieRapport {
                code: "GENESE_INCOHERENTE",
                invariant: "INV-INALT-03",
                message: format!(
                    "genèse déclarée {} différente de la genèse recalculée {} (la seconde est retenue)",
                    declaree_h.en_hex(),
                    recalculee.en_hex()
                ),
                index: None,
                seq: None,
                position: None,
                type_enr: None,
                gravite: GRAVITE_INTEGRITE,
            });
        }

        let rapport = verifier_chaine(
            &declaree.depart,
            &chaine.enregistrements,
            &contexte,
            tete_attendue.as_ref(),
        );
        // Tolérance d'horloge : la plus stricte des politiques connues citées par la source.
        let tolerance = chaine
            .enregistrements
            .iter()
            .filter_map(|e| export.politiques.obtenir(&e.en_tete.politique_id))
            .map(|p| p.tolerance_horloge_ms())
            .min();
        let mut brutes = rapport.anomalies;
        if let Some(tolerance) = tolerance {
            brutes.extend(verifier_journal(&chaine.enregistrements, tolerance));
        }
        brutes.sort_by_key(|a| a.index);
        anomalies.extend(brutes.into_iter().map(|a| {
            let type_enr = chaine
                .enregistrements
                .get(a.index)
                .map(|e| e.en_tete.type_enr.as_str().to_owned());
            anomalie_chaine(a, &chaine.positions, type_enr)
        }));

        sources.push(RapportSource {
            source_id: source_id.as_str().to_owned(),
            depart: if declaree.reprise_seq.is_some() {
                "reprise"
            } else {
                "genese"
            },
            reprise_seq: declaree.reprise_seq,
            nb_enregistrements: rapport.nb_enregistrements,
            tete: rapport.tete.map(|(s, h)| Tete::depuis(s, &h)),
            tete_attendue: tete_attendue.map(|t| Tete::depuis(t.seq, &t.hash)),
            anomalies,
        });
    }

    // Pièces isolées : chacune vérifiée seule (hash, canon, signatures, politique).
    let mut pieces = RapportPieces {
        nb_pieces: export.pieces.enregistrements.len(),
        anomalies: Vec::new(),
    };
    for (i, e) in export.pieces.enregistrements.iter().enumerate() {
        let r = verifier_chaine(&depart_piece(e), std::slice::from_ref(e), &contexte, None);
        let position: Vec<Position> = export
            .pieces
            .positions
            .get(i)
            .cloned()
            .into_iter()
            .collect();
        pieces.anomalies.extend(r.anomalies.into_iter().map(|a| {
            let mut x = anomalie_chaine(a, &position, Some(e.en_tete.type_enr.as_str().to_owned()));
            x.message = format!(
                "pièce {} seq {} : {}",
                e.en_tete.source_id, e.en_tete.seq, x.message
            );
            x.index = None;
            x
        }));
    }

    // Contrôles métier par type.
    let entree = EntreeControle {
        chaines: export
            .chaines
            .iter()
            .map(|(s, c)| {
                (
                    s.clone(),
                    ChaineControlee {
                        enregistrements: &c.enregistrements,
                        depuis_genese: export
                            .sources
                            .get(s)
                            .is_none_or(|d| d.reprise_seq.is_none()),
                    },
                )
            })
            .collect(),
        pieces: &export.pieces.enregistrements,
        jeux: &export.jeux,
        archives_verifiees_ailleurs,
    };
    let bilan = controler(&entree);
    let mut anomalies_generales: Vec<AnomalieRapport> = Vec::new();
    for a in bilan.anomalies {
        let gravite = match a.gravite {
            GraviteControle::Integrite => GRAVITE_INTEGRITE,
            GraviteControle::Incomplet => GRAVITE_INCOMPLET,
        };
        let source = SourceId::nouveau(&a.source_id).ok();
        let chaine = source.as_ref().and_then(|s| export.chaines.get(s));
        let index = chaine.and_then(|c| {
            c.enregistrements
                .iter()
                .position(|e| Some(e.en_tete.seq.get()) == a.seq)
        });
        let piece = export.pieces.enregistrements.iter().position(|e| {
            Some(&e.en_tete.source_id) == source.as_ref() && Some(e.en_tete.seq.get()) == a.seq
        });
        let position = match (chaine, index, piece) {
            (Some(c), Some(i), _) => c.positions.get(i).cloned(),
            (_, _, Some(p)) => export.pieces.positions.get(p).cloned(),
            _ => None,
        };
        let rapport = AnomalieRapport {
            code: a.code,
            invariant: a.invariant,
            message: a.detail,
            index,
            seq: a.seq,
            position,
            type_enr: Some(a.type_enr),
            gravite,
        };
        match (
            index,
            sources.iter_mut().find(|s| s.source_id == a.source_id),
        ) {
            (Some(_), Some(s)) => s.anomalies.push(rapport),
            _ if piece.is_some() => pieces.anomalies.push(rapport),
            _ => anomalies_generales.push(rapport),
        }
    }
    avertissements.extend(bilan.avertissements);
    let controles_par_type = bilan
        .par_type
        .into_iter()
        .map(|(t, c)| {
            (
                t,
                CompteRapport {
                    examines: c.examines,
                    anomalies: c.anomalies,
                },
            )
        })
        .collect();

    anomalies_generales.extend(export.signatures_orphelines.iter().map(|o| AnomalieRapport {
        code: "SIGNATURE_ORPHELINE",
        invariant: "INV-INALT-03",
        message: format!(
            "signature n° {} de {} seq {} sans enregistrement correspondant (enregistrement supprimé ?)",
            o.idx, o.source_id, o.seq
        ),
        index: None,
        seq: Some(o.seq),
        position: Some(o.position.clone()),
        type_enr: None,
        gravite: GRAVITE_INTEGRITE,
    }));

    // Ancre de confiance externe (archivage.md § 14.1).
    match &export.ancre {
        None => avertissements.push(
            "origine des clés non établie : aucune ancre de confiance externe fournie (--ancre), cohérence interne vérifiée seulement (PKI non vérifiée par cette version)"
                .to_owned(),
        ),
        Some(ancre) => {
            for k in export.key_ids.iter().filter(|k| !ancre.contains(*k)) {
                anomalies_generales.push(AnomalieRapport {
                    code: "CLE_HORS_ANCRE",
                    invariant: "LEG-SECU (AR § 14.1)",
                    message: format!(
                        "clé {} du trousseau absente de l'ancre de confiance externe",
                        k.court()
                    ),
                    index: None,
                    seq: None,
                    position: None,
                    type_enr: None,
                    gravite: GRAVITE_INTEGRITE,
                });
            }
        }
    }

    // Manifeste de l'export (F-FIS-13) : fichiers scellés par l'empreinte inscrite dans
    // l'enregistrement EXPORT (contrôlé, lui, dans les exports suivants).
    if let Some(m) = &export.manifeste {
        for d in &m.divergences {
            anomalies_generales.push(AnomalieRapport {
                code: "MANIFESTE_EXPORT_DIVERGENT",
                invariant: "F-FIS-13",
                message: d.clone(),
                index: None,
                seq: None,
                position: None,
                type_enr: None,
                gravite: GRAVITE_INTEGRITE,
            });
        }
    }

    for s in &mut sources {
        s.anomalies.sort_by_key(|a| a.index);
    }
    let mut rapport = Rapport {
        outil: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        verdict: Verdict::Integre,
        code_sortie: 0,
        nb_anomalies: 0,
        implementations: IMPLEMENTATIONS,
        politiques: export.ids_politiques.clone(),
        nb_cles: export.nb_cles,
        ancre_fournie: export.ancre.is_some(),
        nb_jeux: export.jeux.len(),
        controles_par_type,
        sources,
        pieces,
        anomalies_generales,
        avertissements,
        manifeste_export: export.manifeste.as_ref().map(|m| ResumeManifeste {
            sha512: m.sha512.en_hex(),
            nb_fichiers: m.nb_fichiers,
        }),
        archive: None,
    };
    rapport.recalculer();
    Ok(rapport)
}
