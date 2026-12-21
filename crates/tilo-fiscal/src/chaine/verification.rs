// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vérification d'une chaîne (MS § 4.3 « Vérification d'un enregistrement n », INA § 9.2 et
//! § 9.4). Le rapport est typé : il servira à `tilo-verify` et au contrôle d'ingestion.
//!
//! Détecte : altération d'un octet (hash, canon, en-tête), suppression, insertion,
//! réordonnancement, trou de séquence, mauvais chaînage, signature invalide ou manquante,
//! algorithme ou clé non autorisés, politique inconnue ou rétrogradée, troncature de queue (si la
//! tête attendue est fournie : ACK serveur, signataire, ancrage). **Aucune correction
//! automatique** : chaque anomalie est rapportée (puis inscrite au JET `ANOMALIE_INTEGRITE`).

use std::collections::BTreeSet;

use super::{EnregistrementScelle, EtatChaine, controler_canon, hash_enregistrement};
use crate::canon::CANON_V;
use crate::hachage::Empreinte512;
use crate::jet::EvenementJet;
use crate::numerotation::{NatureSource, Seq, SourceId, TypeEnr};
use crate::politique::RegistrePolitiques;
use crate::signature::{AlgId, RoleSignature, Verificateur, message_a_signer};
use crate::trousseau::Trousseau;

/// Ce dont le vérificateur a besoin : politiques, clés publiques, implémentations.
#[derive(Clone, Copy)]
pub struct ContexteVerification<'a> {
    /// Politiques connues.
    pub politiques: &'a RegistrePolitiques,
    /// Clés publiques connues.
    pub trousseau: &'a Trousseau,
    /// Vérificateurs ; pour un algorithme donné, **tous** ceux fournis doivent accepter.
    pub verificateurs: &'a [&'a dyn Verificateur],
}

/// Tête attendue (dernier ACK serveur, état du signataire, ancrage) pour détecter une troncature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TeteAttendue {
    /// Dernière position attendue.
    pub seq: Seq,
    /// Hash attendu à cette position.
    pub hash: Empreinte512,
}

/// Nature d'une anomalie.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NatureAnomalie {
    /// Enregistrement d'une autre source.
    #[error("source {trouvee} au lieu de {attendue}")]
    SourceIncorrecte {
        /// Source attendue.
        attendue: String,
        /// Source trouvée.
        trouvee: String,
    },
    /// Trou, suppression, insertion ou réordonnancement.
    #[error(
        "séquence {trouve} au lieu de {attendu} (trou, suppression, insertion ou réordonnancement)"
    )]
    SequenceNonContigue {
        /// Seq attendu.
        attendu: u64,
        /// Seq trouvé.
        trouve: u64,
    },
    /// `prev_hash` différent du hash recalculé du précédent (ou de la genèse).
    #[error("prev_hash différent du hash de l'enregistrement précédent (chaînage rompu)")]
    ChainageRompu,
    /// Hash recalculé différent du hash stocké.
    #[error("hash recalculé différent du hash stocké (altération)")]
    HashIncorrect,
    /// Algorithme de hachage non admis.
    #[error("algorithme de hachage {code} non pris en charge ou non admis par la politique")]
    HashAlgNonAdmis {
        /// Code lu.
        code: u16,
    },
    /// Version de canon non admise.
    #[error("version de canon {canon_v} non prise en charge ou non admise par la politique")]
    CanonVNonAdmise {
        /// Version lue.
        canon_v: u16,
    },
    /// Canon non canonique ou incohérent avec l'en-tête.
    #[error("canon invalide : {detail}")]
    CanonInvalide {
        /// Détail.
        detail: String,
    },
    /// `num_doc` non contigu pour le type.
    #[error("numéro de document {trouve} au lieu de {attendu} pour le type {type_enr}")]
    NumDocNonContigu {
        /// Type.
        type_enr: String,
        /// Numéro attendu.
        attendu: u64,
        /// Numéro trouvé.
        trouve: u64,
    },
    /// `prev_type_hash` incohérent.
    #[error("prev_type_hash incohérent pour le type {type_enr}")]
    PrevTypeHashIncorrect {
        /// Type.
        type_enr: String,
    },
    /// Politique inconnue du vérificateur.
    #[error("politique inconnue : {politique}")]
    PolitiqueInconnue {
        /// Politique.
        politique: String,
    },
    /// Politique antérieure à la dernière utilisée.
    #[error("politique {politique} rétrogradée (rang {rang} < {dernier})")]
    PolitiqueRetrogradee {
        /// Politique.
        politique: String,
        /// Rang.
        rang: u32,
        /// Dernier rang utilisé.
        dernier: u32,
    },
    /// Politique de formation sur une source réelle, ou inversement.
    #[error("politique {politique} incompatible avec le mode de la source")]
    PolitiqueModeIncoherent {
        /// Politique.
        politique: String,
    },
    /// Signature exigée absente ou invalide.
    #[error("signature exigée {alg} absente ou invalide")]
    SignatureManquante {
        /// Algorithme.
        alg: AlgId,
    },
    /// Signature invalide.
    #[error("signature n° {idx} invalide ({alg}, clé {key_id}) : {detail}")]
    SignatureInvalide {
        /// Rang de la signature.
        idx: usize,
        /// Algorithme.
        alg: AlgId,
        /// Clé (forme courte).
        key_id: String,
        /// Détail.
        detail: String,
    },
    /// Algorithme non accepté par la politique déclarée.
    #[error("signature n° {idx} : algorithme {alg} non accepté par la politique")]
    AlgorithmeNonAccepte {
        /// Rang de la signature.
        idx: usize,
        /// Algorithme.
        alg: AlgId,
    },
    /// Clé inconnue.
    #[error("signature n° {idx} : clé inconnue {key_id}")]
    CleInconnue {
        /// Rang de la signature.
        idx: usize,
        /// Clé (forme courte).
        key_id: String,
    },
    /// Clé d'un autre algorithme ou d'une autre source.
    #[error("signature n° {idx} : clé {key_id} non autorisée pour cet algorithme ou cette source")]
    CleNonAutorisee {
        /// Rang de la signature.
        idx: usize,
        /// Clé (forme courte).
        key_id: String,
    },
    /// Aucun vérificateur fourni pour l'algorithme.
    #[error("signature n° {idx} : aucun vérificateur pour {alg}")]
    VerificateurAbsent {
        /// Rang de la signature.
        idx: usize,
        /// Algorithme.
        alg: AlgId,
    },
    /// Événement JET non conforme au catalogue.
    #[error("événement JET non conforme : {detail}")]
    JetNonConforme {
        /// Détail.
        detail: String,
    },
    /// Changement de version logicielle non porté par `VERSION_LOGICIEL`.
    #[error("changement de version {ancienne} → {nouvelle} sans événement VERSION_LOGICIEL")]
    VersionNonJustifiee {
        /// Version précédente.
        ancienne: String,
        /// Nouvelle version.
        nouvelle: String,
    },
    /// Recul d'horloge au-delà de la tolérance sans `HEURE_CORRIGEE`.
    #[error("recul d'horloge de {recul_ms} ms sans HEURE_CORRIGEE")]
    HorodatageRecule {
        /// Recul constaté.
        recul_ms: i64,
    },
    /// Tête finale différente de la tête attendue.
    #[error(
        "tête {trouvee:?} différente de la tête attendue {attendue} (troncature ou divergence)"
    )]
    TeteInattendue {
        /// Seq attendu.
        attendue: u64,
        /// Seq trouvé.
        trouvee: Option<u64>,
    },
}

impl NatureAnomalie {
    /// Invariant ou exigence concerné (INA § 9.2).
    #[must_use]
    pub const fn invariant(&self) -> &'static str {
        match self {
            NatureAnomalie::HashIncorrect | NatureAnomalie::CanonInvalide { .. } => "INV-INALT-01",
            NatureAnomalie::SourceIncorrecte { .. }
            | NatureAnomalie::SequenceNonContigue { .. }
            | NatureAnomalie::ChainageRompu
            | NatureAnomalie::NumDocNonContigu { .. }
            | NatureAnomalie::PrevTypeHashIncorrect { .. } => "INV-INALT-03",
            NatureAnomalie::JetNonConforme { .. } => "INV-INALT-08",
            NatureAnomalie::HorodatageRecule { .. } => "INV-INALT-09",
            NatureAnomalie::TeteInattendue { .. } => "INV-INALT-10",
            NatureAnomalie::VersionNonJustifiee { .. } => "INV-INALT-14",
            NatureAnomalie::PolitiqueModeIncoherent { .. } => "INV-INALT-16",
            NatureAnomalie::HashAlgNonAdmis { .. }
            | NatureAnomalie::CanonVNonAdmise { .. }
            | NatureAnomalie::PolitiqueInconnue { .. }
            | NatureAnomalie::PolitiqueRetrogradee { .. }
            | NatureAnomalie::SignatureManquante { .. }
            | NatureAnomalie::SignatureInvalide { .. }
            | NatureAnomalie::AlgorithmeNonAccepte { .. }
            | NatureAnomalie::CleInconnue { .. }
            | NatureAnomalie::CleNonAutorisee { .. }
            | NatureAnomalie::VerificateurAbsent { .. } => "LEG-SECU (ADR 0001, MS § 4.5)",
        }
    }
}

/// Une anomalie, localisée dans la suite vérifiée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anomalie {
    /// Indice dans la suite fournie (0 = premier), ou longueur de la suite pour une anomalie de fin.
    pub index: usize,
    /// `seq` déclaré par l'enregistrement, s'il y en a un.
    pub seq: Option<u64>,
    /// Nature.
    pub nature: NatureAnomalie,
}

/// Rapport de vérification d'une chaîne.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapportVerification {
    /// Source vérifiée.
    pub source_id: SourceId,
    /// Nombre d'enregistrements examinés.
    pub nb_enregistrements: usize,
    /// Anomalies (vide si la chaîne est intègre).
    pub anomalies: Vec<Anomalie>,
    /// Tête recalculée à la fin.
    pub tete: Option<(Seq, Empreinte512)>,
}

impl RapportVerification {
    /// Vrai si aucune anomalie n'a été trouvée.
    #[must_use]
    pub fn est_valide(&self) -> bool {
        self.anomalies.is_empty()
    }
}

/// Vérifie une suite d'enregistrements d'une source à partir d'un état de départ (genèse ou
/// reprise). Ne s'arrête pas à la première anomalie : se resynchronise sur l'enregistrement lu.
#[must_use]
pub fn verifier_chaine(
    depart: &EtatChaine,
    enregistrements: &[EnregistrementScelle],
    contexte: &ContexteVerification<'_>,
    tete_attendue: Option<&TeteAttendue>,
) -> RapportVerification {
    let mut etat = depart.clone();
    let mut anomalies = Vec::new();
    for (index, enregistrement) in enregistrements.iter().enumerate() {
        let seq = Some(enregistrement.en_tete.seq.get());
        for nature in verifier_enregistrement(&mut etat, enregistrement, contexte) {
            anomalies.push(Anomalie { index, seq, nature });
        }
    }
    if let Some(attendue) = tete_attendue {
        let conforme = etat
            .dernier
            .is_some_and(|(s, h)| s == attendue.seq && h == attendue.hash);
        if !conforme {
            anomalies.push(Anomalie {
                index: enregistrements.len(),
                seq: None,
                nature: NatureAnomalie::TeteInattendue {
                    attendue: attendue.seq.get(),
                    trouvee: etat.dernier.map(|(s, _)| s.get()),
                },
            });
        }
    }
    RapportVerification {
        source_id: depart.source_id.clone(),
        nb_enregistrements: enregistrements.len(),
        anomalies,
        tete: etat.dernier,
    }
}

fn verifier_enregistrement(
    etat: &mut EtatChaine,
    enregistrement: &EnregistrementScelle,
    contexte: &ContexteVerification<'_>,
) -> Vec<NatureAnomalie> {
    let mut anomalies = Vec::new();
    let h = &enregistrement.en_tete;

    // INV-INALT-03 : source, contiguïté et chaînage.
    if h.source_id != etat.source_id {
        anomalies.push(NatureAnomalie::SourceIncorrecte {
            attendue: etat.source_id.as_str().to_owned(),
            trouvee: h.source_id.as_str().to_owned(),
        });
    }
    let seq_attendu = etat.dernier.map_or(1, |(s, _)| s.get().saturating_add(1));
    if h.seq.get() != seq_attendu {
        anomalies.push(NatureAnomalie::SequenceNonContigue {
            attendu: seq_attendu,
            trouve: h.seq.get(),
        });
    }
    if h.prev_hash != etat.prev_hash_attendu() {
        anomalies.push(NatureAnomalie::ChainageRompu);
    }

    // Politique déclarée (MS § 4.5).
    let politique = contexte.politiques.obtenir(&h.politique_id);
    match politique {
        None => anomalies.push(NatureAnomalie::PolitiqueInconnue {
            politique: h.politique_id.as_str().to_owned(),
        }),
        Some(p) => {
            if let Some(dernier) = etat.dernier_rang_politique.filter(|r| p.rang() < *r) {
                anomalies.push(NatureAnomalie::PolitiqueRetrogradee {
                    politique: p.id().as_str().to_owned(),
                    rang: p.rang(),
                    dernier,
                });
            }
            if p.ecole() != (h.source_id.nature() == NatureSource::Formation) {
                anomalies.push(NatureAnomalie::PolitiqueModeIncoherent {
                    politique: p.id().as_str().to_owned(),
                });
            }
        }
    }
    if !h.hash_alg.est_pris_en_charge() || politique.is_some_and(|p| !p.admet_hash(h.hash_alg)) {
        anomalies.push(NatureAnomalie::HashAlgNonAdmis {
            code: h.hash_alg.code(),
        });
    }
    if h.canon_v != CANON_V || politique.is_some_and(|p| !p.admet_canon(h.canon_v)) {
        anomalies.push(NatureAnomalie::CanonVNonAdmise { canon_v: h.canon_v });
    }

    // INV-INALT-01 : hash recalculé, canon canonique et cohérent avec l'en-tête.
    let hash_reel = match hash_enregistrement(h, &enregistrement.canon) {
        Ok(calcule) => {
            if calcule != enregistrement.hash {
                anomalies.push(NatureAnomalie::HashIncorrect);
            }
            calcule
        }
        // hash_alg déjà signalé (ou cadre impossible) : on se resynchronise sur le hash stocké.
        Err(_) => enregistrement.hash,
    };
    if h.canon_v == CANON_V {
        if let Err(e) = controler_canon(h.canon_v, &h.type_enr, &enregistrement.canon) {
            anomalies.push(NatureAnomalie::CanonInvalide {
                detail: e.to_string(),
            });
        } else if h.type_enr == TypeEnr::JET {
            // INV-INALT-08 : conformité au catalogue.
            match EvenementJet::depuis_canon(&enregistrement.canon)
                .and_then(|e| e.valider().map(|()| e))
            {
                Ok(evenement) if evenement.source_id != h.source_id => {
                    anomalies.push(NatureAnomalie::JetNonConforme {
                        detail: "source du canon différente de celle de l'en-tête".to_owned(),
                    });
                }
                Ok(_) => {}
                Err(e) => anomalies.push(NatureAnomalie::JetNonConforme {
                    detail: e.to_string(),
                }),
            }
        }
    }

    // Compteur par type et chaîne secondaire.
    let (num_attendu, prev_type_attendu) = etat
        .par_type
        .get(&h.type_enr)
        .map_or((1, None), |(n, ph)| (n.get().saturating_add(1), Some(*ph)));
    if h.num_doc.get() != num_attendu {
        anomalies.push(NatureAnomalie::NumDocNonContigu {
            type_enr: h.type_enr.as_str().to_owned(),
            attendu: num_attendu,
            trouve: h.num_doc.get(),
        });
    }
    if h.prev_type_hash != prev_type_attendu {
        anomalies.push(NatureAnomalie::PrevTypeHashIncorrect {
            type_enr: h.type_enr.as_str().to_owned(),
        });
    }

    // Signatures (ADR 0001 règle 1) : sur le hash **recalculé**.
    let mode = h.source_id.mode();
    let mut valides: BTreeSet<AlgId> = BTreeSet::new();
    for (idx, signature) in enregistrement.signatures.iter().enumerate() {
        let alg = signature.alg_id;
        if politique.is_some_and(|p| !p.accepte(alg)) || !alg.est_pris_en_charge() {
            anomalies.push(NatureAnomalie::AlgorithmeNonAccepte { idx, alg });
            continue;
        }
        let Some(cle) = contexte.trousseau.obtenir(&signature.key_id) else {
            anomalies.push(NatureAnomalie::CleInconnue {
                idx,
                key_id: signature.key_id.court(),
            });
            continue;
        };
        if !cle.autorise(alg, &h.source_id) {
            anomalies.push(NatureAnomalie::CleNonAutorisee {
                idx,
                key_id: signature.key_id.court(),
            });
            continue;
        }
        let verificateurs: Vec<&&dyn Verificateur> = contexte
            .verificateurs
            .iter()
            .filter(|v| v.alg_id() == alg)
            .collect();
        if verificateurs.is_empty() {
            anomalies.push(NatureAnomalie::VerificateurAbsent { idx, alg });
            continue;
        }
        let tbs = match message_a_signer(
            mode,
            alg,
            &signature.key_id,
            signature.role,
            h.hash_alg,
            &hash_reel,
            &h.politique_id,
        ) {
            Ok(tbs) => tbs,
            Err(e) => {
                anomalies.push(NatureAnomalie::SignatureInvalide {
                    idx,
                    alg,
                    key_id: signature.key_id.court(),
                    detail: e.to_string(),
                });
                continue;
            }
        };
        let echec = verificateurs
            .iter()
            .find_map(|v| v.verifier(cle.spki_der(), &tbs, &signature.valeur).err());
        match echec {
            Some(e) => anomalies.push(NatureAnomalie::SignatureInvalide {
                idx,
                alg,
                key_id: signature.key_id.court(),
                detail: e.to_string(),
            }),
            None if signature.role == RoleSignature::Emetteur => {
                valides.insert(alg);
            }
            None => {}
        }
    }
    if let Some(p) = politique {
        for alg in p.algs_obligatoires() {
            if !valides.contains(alg) {
                anomalies.push(NatureAnomalie::SignatureManquante { alg: *alg });
            }
        }
    }

    // Avance sur ce qui a été lu (resynchronisation).
    etat.dernier = Some((h.seq, hash_reel));
    etat.par_type
        .insert(h.type_enr.clone(), (h.num_doc, hash_reel));
    if let Some(p) = politique {
        etat.dernier_rang_politique = Some(
            etat.dernier_rang_politique
                .map_or(p.rang(), |r| r.max(p.rang())),
        );
    }
    anomalies
}
