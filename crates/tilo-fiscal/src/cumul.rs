// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Cumul des corrections sur un original (INV-INALT-05, INV-INALT-06 ; CL § 3.2 règle 1 ;
//! IN § 4.4) : contrôle **pur**, sur les tickets scellés connus, qu'une correction
//! - vise un original connu, de hash identique (I-INA-06) ;
//! - ne corrige pas une correction (seule une \`REEMISSION\` vise une annulation, une seule fois) ;
//! - n'annule pas deux fois le même original (**une seule annulation totale**), ni un original déjà
//!   partiellement rendu (l'annulation, inverse exact, dépasserait le montant restant) ;
//! - ne rend pas au-delà de l'original : Σ |TTC| des retours ≤ TTC de l'original, et par ligne
//!   Σ quantités rendues ≤ quantité vendue.
//!
//! Le poste contrôle **avant** de sceller sur tout ce qu'il connaît (sa chaîne) ; le serveur et
//! \`tilo-verify\` rejouent le même registre sur l'ensemble des sources (IN § 4.4 : un dépassement
//! inter-postes constaté à l'ingestion est signalé par \`RETOUR_EXCEDENTAIRE\`, pas mis en
//! quarantaine).

use std::collections::BTreeMap;

use crate::chaine::RefEnregistrement;
use crate::hachage::Empreinte512;
use crate::numerotation::{Seq, SourceId};
use crate::schema::{ErreurSchema, absolu, somme};
use crate::ticket::{NatureTicket, TicketCanonV1, TypeCorrection};

/// Refus d'une correction par le registre des cumuls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurCumul {
    /// L'original n'est pas connu du registre (autre poste hors ligne, ou référence forgée).
    #[error("original {source_id} seq {seq} inconnu du registre")]
    OriginalInconnu {
        /// Source de l'original.
        source_id: String,
        /// Position de l'original.
        seq: u64,
    },
    /// Règle de correction violée.
    #[error("{invariant} : {detail}")]
    Incoherence {
        /// Identifiant d'invariant.
        invariant: &'static str,
        /// Détail.
        detail: String,
    },
    /// Dépassement de la borne canonique.
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
}

fn refus(invariant: &'static str, detail: impl Into<String>) -> ErreurCumul {
    ErreurCumul::Incoherence {
        invariant,
        detail: detail.into(),
    }
}

/// État d'un ticket pouvant être corrigé (vente) ou ré-émis (annulation).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Original {
    hash: Empreinte512,
    nature: NatureTicket,
    ttc: i64,
    /// Quantité (millièmes, valeur absolue) par numéro de ligne.
    quantites: BTreeMap<u32, i64>,
    /// Σ |TTC| des retours déjà enregistrés.
    rendu_ttc: i64,
    /// Σ |quantités| rendues par ligne de l'original.
    rendu_quantites: BTreeMap<u32, i64>,
    annule: bool,
    reemis: bool,
}

/// Clé d'un original : (source, position).
type CleOriginal = (SourceId, Seq);

/// Registre des originaux et de leurs corrections, alimenté dans l'ordre de validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistreCorrections {
    originaux: BTreeMap<CleOriginal, Original>,
}

impl RegistreCorrections {
    /// Registre vide.
    #[must_use]
    pub fn nouveau() -> Self {
        Self::default()
    }

    /// L'original \`(source, seq)\` est-il connu ?
    #[must_use]
    pub fn connait(&self, source_id: &SourceId, seq: Seq) -> bool {
        self.originaux.contains_key(&(source_id.clone(), seq))
    }

    /// Nombre de tickets suivis.
    #[must_use]
    pub fn len(&self) -> usize {
        self.originaux.len()
    }

    /// Registre vide ?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.originaux.is_empty()
    }

    /// Contrôle une correction **avant** son scellement, sans rien modifier. Un ticket sans
    /// correction est toujours admis.
    pub fn controler(&self, t: &TicketCanonV1) -> Result<(), ErreurCumul> {
        self.effet(t).map(|_| ())
    }

    /// Enregistre un ticket scellé et validé : applique sa correction au cumul de l'original
    /// (après contrôle) et le retient comme original possible d'une correction future.
    pub fn enregistrer(
        &mut self,
        reference: &RefEnregistrement,
        t: &TicketCanonV1,
    ) -> Result<(), ErreurCumul> {
        if let Some((cle, nouvel)) = self.effet(t)? {
            self.originaux.insert(cle, nouvel);
        }
        if matches!(t.nature, NatureTicket::Vente | NatureTicket::Annulation) {
            let mut quantites = BTreeMap::new();
            for l in &t.lignes {
                quantites.insert(l.num, absolu(l.quantite_milli)?);
            }
            self.originaux.insert(
                (reference.source_id.clone(), reference.seq),
                Original {
                    hash: reference.hash,
                    nature: t.nature,
                    ttc: t.totaux.ttc,
                    quantites,
                    rendu_ttc: 0,
                    rendu_quantites: BTreeMap::new(),
                    annule: false,
                    reemis: false,
                },
            );
        }
        Ok(())
    }

    /// Nouvel état de l'original visé par la correction de \`t\` (aucun si \`t\` n'en porte pas).
    fn effet(&self, t: &TicketCanonV1) -> Result<Option<(CleOriginal, Original)>, ErreurCumul> {
        let Some(c) = &t.correction else {
            return Ok(None);
        };
        let cle = (c.origine.source_id.clone(), c.origine.seq);
        let Some(o) = self.originaux.get(&cle) else {
            return Err(ErreurCumul::OriginalInconnu {
                source_id: c.origine.source_id.as_str().to_owned(),
                seq: c.origine.seq.get(),
            });
        };
        if o.hash != c.origine.hash {
            return Err(refus(
                "INV-INALT-05",
                "hash de l'original différent de la référence",
            ));
        }
        let mut n = o.clone();
        match c.type_correction {
            TypeCorrection::Reemission => {
                if o.nature != NatureTicket::Annulation {
                    return Err(refus("INV-INALT-06", "une ré-émission vise une annulation"));
                }
                if o.reemis {
                    return Err(refus("INV-INALT-06", "annulation déjà ré-émise"));
                }
                n.reemis = true;
            }
            TypeCorrection::AnnulationTotale | TypeCorrection::CorrectionReglement => {
                if o.nature != NatureTicket::Vente {
                    return Err(refus("INV-INALT-06", "pas de correction de correction"));
                }
                if o.annule {
                    return Err(refus(
                        "INV-INALT-06",
                        "original déjà annulé : une seule annulation totale",
                    ));
                }
                if o.rendu_ttc != 0 || !o.rendu_quantites.is_empty() {
                    return Err(refus(
                        "INV-INALT-06",
                        "original déjà partiellement rendu : l'annulation dépasserait le restant",
                    ));
                }
                if t.totaux.ttc.checked_add(o.ttc) != Some(0) {
                    return Err(refus(
                        "INV-INALT-05",
                        "une annulation est l'inverse exact de l'original",
                    ));
                }
                n.annule = true;
            }
            TypeCorrection::RetourPartiel | TypeCorrection::RetourEchange => {
                if o.nature != NatureTicket::Vente {
                    return Err(refus("INV-INALT-06", "pas de correction de correction"));
                }
                if o.annule {
                    return Err(refus("INV-INALT-06", "retour sur un original annulé"));
                }
                n.rendu_ttc = somme(o.rendu_ttc, absolu(t.totaux.ttc)?)?;
                if n.rendu_ttc > o.ttc {
                    return Err(refus(
                        "INV-INALT-06",
                        format!(
                            "retours cumulés {} > montant de l'original {}",
                            n.rendu_ttc, o.ttc
                        ),
                    ));
                }
                for l in &t.lignes {
                    let Some(k) = l.ref_num else { continue };
                    let Some(vendu) = o.quantites.get(&k) else {
                        return Err(refus(
                            "INV-INALT-06",
                            format!("ligne {k} absente de l'original"),
                        ));
                    };
                    let e = n.rendu_quantites.entry(k).or_insert(0);
                    *e = somme(*e, absolu(l.quantite_milli)?)?;
                    if *e > *vendu {
                        return Err(refus(
                            "INV-INALT-06",
                            format!("ligne {k} : quantité rendue au-delà de la quantité vendue"),
                        ));
                    }
                }
            }
        }
        Ok(Some((cle, n)))
    }
}
