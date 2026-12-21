// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Moteur unique de totaux (MS § 8.4 ; CL § 3) : fonction **pure** `agreger` des tickets scellés
//! d'une période et additivité `fusionner` (INV-CLO-07). Utilisé à l'identique par le Z du poste,
//! les clôtures supérieures et `tilo-verify`, qui recalcule avec le `moteur_v` déclaré.
//!
//! Le moteur lit les **valeurs stockées** des tickets (`totaux`, `tva[]`, `reglements[]`) et ne
//! recalcule jamais la TVA sur des sommes (CL § 3.3) : aucun écart d'arrondi entre Σ tickets et Z.

use std::collections::BTreeMap;

use crate::canon::ValeurCanonique;
use crate::schema::{Champs, ErreurSchema, Objet, absolu, difference, invalide, somme};
use crate::ticket::{FormeTicket, Montants, NatureTicket, TicketCanonV1, TypeCorrection};

/// Version courante du moteur de totaux.
pub const MOTEUR_V: u16 = 1;

/// Versions du moteur que ce code sait rejouer (le vérificateur les garde toutes, CL § 8.2).
pub const MOTEURS_PRIS_EN_CHARGE: &[u16] = &[1];

/// Ventilation d'un taux dans une clôture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TvaCloture {
    /// Base HT.
    pub base_ht: i64,
    /// TVA.
    pub tva: i64,
    /// TTC.
    pub ttc: i64,
    /// Nombre de lignes de ce taux.
    pub nb_lignes: i64,
}

/// Totaux d'une nature de ticket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TotauxNature {
    /// Nombre de tickets.
    pub nb: i64,
    /// Montants signés.
    pub montants: Montants,
}

/// Totaux d'un moyen de paiement (CL § 3.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TotauxMoyen {
    /// Nombre de règlements.
    pub nb: i64,
    /// Σ montants (signé).
    pub encaisse: i64,
    /// Σ rendus.
    pub rendu: i64,
    /// `encaisse − rendu`.
    pub net: i64,
}

/// Compteur d'un type de correction (I-INA-22).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompteurCorrection {
    /// Nombre.
    pub nb: i64,
    /// TTC signé.
    pub ttc: i64,
}

/// Compteurs issus des tickets (CL § 8.2 ; les compteurs issus d'autres types d'enregistrement
/// — duplicatas, tiroir sans vente… — restent à ajouter, voir README).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compteurs {
    /// Tickets par nature (les trois natures toujours présentes).
    pub tickets: BTreeMap<NatureTicket, i64>,
    /// Notes.
    pub notes: i64,
    /// Tickets émis hors ligne.
    pub tickets_hors_ligne: i64,
    /// Corrections de tickets de périodes closes.
    pub corrections_periodes_anterieures: i64,
    /// Corrections par type (les cinq types toujours présents).
    pub corrections_par_type: BTreeMap<TypeCorrection, CompteurCorrection>,
}

impl Default for Compteurs {
    fn default() -> Self {
        Compteurs {
            tickets: NatureTicket::TOUS.iter().map(|n| (*n, 0)).collect(),
            notes: 0,
            tickets_hors_ligne: 0,
            corrections_periodes_anterieures: 0,
            corrections_par_type: TypeCorrection::TOUS
                .iter()
                .map(|t| (*t, CompteurCorrection::default()))
                .collect(),
        }
    }
}

/// Remises de la période (informatif, déjà inclus dans le CA).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Remises {
    /// Σ des remises de ligne, dans la base de chaque ticket (D-CAT-12 : TTC par défaut).
    pub lignes: i64,
    /// Σ TTC des remises de ticket.
    pub globales_ttc: i64,
}

/// Agrégats d'une période (CL § 15 `Agregats`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agregats {
    /// CA signé.
    pub ca: Montants,
    /// Ventilation par taux (points de base), taux rencontrés seulement.
    pub tva: BTreeMap<u32, TvaCloture>,
    /// Totaux par nature (les trois natures toujours présentes).
    pub natures: BTreeMap<NatureTicket, TotauxNature>,
    /// Totaux par moyen de paiement rencontré.
    pub reglements: BTreeMap<String, TotauxMoyen>,
    /// Remises.
    pub remises: Remises,
    /// Compteurs.
    pub compteurs: Compteurs,
}

impl Default for Agregats {
    fn default() -> Self {
        Agregats {
            ca: Montants::ZERO,
            tva: BTreeMap::new(),
            natures: NatureTicket::TOUS
                .iter()
                .map(|n| (*n, TotauxNature::default()))
                .collect(),
            reglements: BTreeMap::new(),
            remises: Remises::default(),
            compteurs: Compteurs::default(),
        }
    }
}

fn plus_montants(a: &mut Montants, b: &Montants) -> Result<(), ErreurSchema> {
    *a = a.plus(b)?;
    Ok(())
}

fn incr(a: &mut i64, b: i64) -> Result<(), ErreurSchema> {
    *a = somme(*a, b)?;
    Ok(())
}

impl Agregats {
    /// Agrégats nuls.
    #[must_use]
    pub fn vide() -> Self {
        Self::default()
    }

    /// Ajoute un ticket (CL § 3.1).
    pub fn ajouter_ticket(&mut self, t: &TicketCanonV1) -> Result<(), ErreurSchema> {
        plus_montants(&mut self.ca, &t.totaux)?;
        for v in &t.tva {
            let nb = t
                .lignes
                .iter()
                .filter(|l| l.taux_tva_bp == Some(v.taux_tva_bp))
                .count();
            let e = self.tva.entry(v.taux_tva_bp).or_default();
            incr(&mut e.base_ht, v.montants.ht)?;
            incr(&mut e.tva, v.montants.tva)?;
            incr(&mut e.ttc, v.montants.ttc)?;
            incr(
                &mut e.nb_lignes,
                i64::try_from(nb).map_err(|_| ErreurSchema::Depassement)?,
            )?;
        }
        let n = self.natures.entry(t.nature).or_default();
        incr(&mut n.nb, 1)?;
        plus_montants(&mut n.montants, &t.totaux)?;
        for r in &t.reglements {
            let m = self.reglements.entry(r.moyen.clone()).or_default();
            incr(&mut m.nb, 1)?;
            incr(&mut m.encaisse, r.montant)?;
            incr(&mut m.rendu, r.rendu)?;
            incr(&mut m.net, difference(r.montant, r.rendu)?)?;
        }
        for l in &t.lignes {
            incr(&mut self.remises.lignes, l.remise)?;
        }
        for r in &t.remises_globales {
            for v in &r.ventilation {
                incr(&mut self.remises.globales_ttc, v.montants.ttc)?;
            }
        }
        let c = &mut self.compteurs;
        incr(c.tickets.entry(t.nature).or_default(), 1)?;
        if t.forme == FormeTicket::Note {
            incr(&mut c.notes, 1)?;
        }
        if t.hors_ligne {
            incr(&mut c.tickets_hors_ligne, 1)?;
        }
        if let Some(corr) = &t.correction {
            if corr.origine_periode_close {
                incr(&mut c.corrections_periodes_anterieures, 1)?;
            }
            let e = c
                .corrections_par_type
                .entry(corr.type_correction)
                .or_default();
            incr(&mut e.nb, 1)?;
            incr(&mut e.ttc, t.totaux.ttc)?;
        }
        Ok(())
    }

    /// Additivité (INV-CLO-07) : fusion par clé, composante par composante.
    pub fn fusionner(&self, autre: &Agregats) -> Result<Agregats, ErreurSchema> {
        let mut r = self.clone();
        plus_montants(&mut r.ca, &autre.ca)?;
        for (taux, v) in &autre.tva {
            let e = r.tva.entry(*taux).or_default();
            incr(&mut e.base_ht, v.base_ht)?;
            incr(&mut e.tva, v.tva)?;
            incr(&mut e.ttc, v.ttc)?;
            incr(&mut e.nb_lignes, v.nb_lignes)?;
        }
        for (nature, v) in &autre.natures {
            let e = r.natures.entry(*nature).or_default();
            incr(&mut e.nb, v.nb)?;
            plus_montants(&mut e.montants, &v.montants)?;
        }
        for (moyen, v) in &autre.reglements {
            let e = r.reglements.entry(moyen.clone()).or_default();
            incr(&mut e.nb, v.nb)?;
            incr(&mut e.encaisse, v.encaisse)?;
            incr(&mut e.rendu, v.rendu)?;
            incr(&mut e.net, v.net)?;
        }
        incr(&mut r.remises.lignes, autre.remises.lignes)?;
        incr(&mut r.remises.globales_ttc, autre.remises.globales_ttc)?;
        let (c, o) = (&mut r.compteurs, &autre.compteurs);
        for (nature, nb) in &o.tickets {
            incr(c.tickets.entry(*nature).or_default(), *nb)?;
        }
        incr(&mut c.notes, o.notes)?;
        incr(&mut c.tickets_hors_ligne, o.tickets_hors_ligne)?;
        incr(
            &mut c.corrections_periodes_anterieures,
            o.corrections_periodes_anterieures,
        )?;
        for (tc, v) in &o.corrections_par_type {
            let e = c.corrections_par_type.entry(*tc).or_default();
            incr(&mut e.nb, v.nb)?;
            incr(&mut e.ttc, v.ttc)?;
        }
        Ok(r)
    }

    /// TTC d'une nature.
    #[must_use]
    pub fn ttc_nature(&self, nature: NatureTicket) -> i64 {
        self.natures.get(&nature).map_or(0, |n| n.montants.ttc)
    }

    /// Σ |TTC| des tickets de la période = ventes − annulations − retours (signes imposés).
    pub fn abs_ttc(&self) -> Result<i64, ErreurSchema> {
        let mut total = 0i64;
        for n in self.natures.values() {
            total = somme(total, absolu(n.montants.ttc)?)?;
        }
        Ok(total)
    }

    /// Nombre de tickets de la période.
    pub fn nb_tickets(&self) -> Result<i64, ErreurSchema> {
        self.natures.values().try_fold(0, |a, n| somme(a, n.nb))
    }

    /// Première composante qui diffère de `autre` (diagnostic des écarts INV-CLO-01 / 07).
    #[must_use]
    pub fn premiere_difference(&self, autre: &Agregats) -> Option<&'static str> {
        if self.ca != autre.ca {
            Some("ca")
        } else if self.tva != autre.tva {
            Some("tva")
        } else if self.natures != autre.natures {
            Some("natures")
        } else if self.reglements != autre.reglements {
            Some("reglements")
        } else if self.remises != autre.remises {
            Some("remises")
        } else if self.compteurs != autre.compteurs {
            Some("compteurs")
        } else {
            None
        }
    }

    /// Écrit les agrégats dans l'objet canonique d'une clôture (`ca`, `tva`, `natures`,
    /// `reglements`, `remises`, `compteurs`).
    pub(crate) fn ecrire(&self, o: &mut Objet) {
        o.val("ca", self.ca.valeur())
            .val(
                "tva",
                ValeurCanonique::Tableau(
                    self.tva
                        .iter()
                        .map(|(taux, v)| {
                            Objet::new()
                                .ent("taux_bp", i64::from(*taux))
                                .ent("base_ht", v.base_ht)
                                .ent("tva", v.tva)
                                .ent("ttc", v.ttc)
                                .ent("nb_lignes", v.nb_lignes)
                                .fin()
                        })
                        .collect(),
                ),
            )
            .val(
                "natures",
                ValeurCanonique::Tableau(
                    self.natures
                        .iter()
                        .map(|(nature, v)| {
                            let mut n = Objet::new();
                            n.ch("nature", nature.code()).ent("nb", v.nb);
                            v.montants.ecrire(&mut n, "");
                            n.fin()
                        })
                        .collect(),
                ),
            )
            .val(
                "reglements",
                ValeurCanonique::Tableau(
                    self.reglements
                        .iter()
                        .map(|(moyen, v)| {
                            Objet::new()
                                .ch("moyen", moyen)
                                .ent("nb", v.nb)
                                .ent("encaisse", v.encaisse)
                                .ent("rendu", v.rendu)
                                .ent("net", v.net)
                                .fin()
                        })
                        .collect(),
                ),
            )
            .val(
                "remises",
                Objet::new()
                    .ent("lignes", self.remises.lignes)
                    .ent("globales_ttc", self.remises.globales_ttc)
                    .fin(),
            );
        let c = &self.compteurs;
        let mut tickets = Objet::new();
        for (nature, nb) in &c.tickets {
            tickets.ent(&nature.code().to_ascii_lowercase(), *nb);
        }
        let mut corrections = Objet::new();
        for (tc, v) in &c.corrections_par_type {
            corrections.val(
                &tc.code().to_ascii_lowercase(),
                Objet::new().ent("nb", v.nb).ent("ttc", v.ttc).fin(),
            );
        }
        o.val(
            "compteurs",
            Objet::new()
                .val("tickets", tickets.fin())
                .ent("notes", c.notes)
                .ent("tickets_hors_ligne", c.tickets_hors_ligne)
                .ent(
                    "corrections_periodes_anterieures",
                    c.corrections_periodes_anterieures,
                )
                .val("corrections_par_type", corrections.fin())
                .fin(),
        );
    }

    /// Relit les agrégats d'une clôture.
    pub(crate) fn lire(c: &mut Champs) -> Result<Agregats, ErreurSchema> {
        let ca = Montants::depuis_valeur(c.objet("ca")?)?;
        let mut tva = BTreeMap::new();
        for v in c.tableau("tva")? {
            let mut t = Champs::depuis(v, "tva")?;
            let taux: u32 = t.naturel("taux_bp")?;
            let ligne = TvaCloture {
                base_ht: t.entier("base_ht")?,
                tva: t.entier("tva")?,
                ttc: t.entier("ttc")?,
                nb_lignes: t.entier("nb_lignes")?,
            };
            t.terminer()?;
            if tva.insert(taux, ligne).is_some() || tva.keys().next_back() != Some(&taux) {
                return Err(invalide("tva", "taux non triés ou en double"));
            }
        }
        let mut natures = BTreeMap::new();
        for v in c.tableau("natures")? {
            let mut n = Champs::depuis(v, "natures")?;
            let texte = n.chaine("nature")?;
            let nature =
                NatureTicket::depuis_code(&texte).ok_or_else(|| invalide("nature", texte))?;
            let totaux = TotauxNature {
                nb: n.entier("nb")?,
                montants: Montants::lire(&mut n, "")?,
            };
            n.terminer()?;
            if natures.insert(nature, totaux).is_some()
                || natures.keys().next_back() != Some(&nature)
            {
                return Err(invalide("natures", "natures non triées ou en double"));
            }
        }
        if natures.len() != NatureTicket::TOUS.len() {
            return Err(invalide("natures", "les trois natures sont obligatoires"));
        }
        let mut reglements = BTreeMap::new();
        for v in c.tableau("reglements")? {
            let mut r = Champs::depuis(v, "reglements")?;
            let moyen = r.code("moyen")?;
            let totaux = TotauxMoyen {
                nb: r.entier("nb")?,
                encaisse: r.entier("encaisse")?,
                rendu: r.entier("rendu")?,
                net: r.entier("net")?,
            };
            r.terminer()?;
            if reglements.insert(moyen.clone(), totaux).is_some()
                || reglements.keys().next_back() != Some(&moyen)
            {
                return Err(invalide("reglements", "moyens non triés ou en double"));
            }
        }
        let mut rm = c.objet("remises")?;
        let remises = Remises {
            lignes: rm.entier("lignes")?,
            globales_ttc: rm.entier("globales_ttc")?,
        };
        rm.terminer()?;
        let mut cp = c.objet("compteurs")?;
        let mut t = cp.objet("tickets")?;
        let mut tickets = BTreeMap::new();
        for nature in NatureTicket::TOUS {
            tickets.insert(*nature, t.entier(&nature.code().to_ascii_lowercase())?);
        }
        t.terminer()?;
        let notes = cp.entier("notes")?;
        let tickets_hors_ligne = cp.entier("tickets_hors_ligne")?;
        let corrections_periodes_anterieures = cp.entier("corrections_periodes_anterieures")?;
        let mut ct = cp.objet("corrections_par_type")?;
        let mut corrections_par_type = BTreeMap::new();
        for tc in TypeCorrection::TOUS {
            let mut e = Champs::depuis(
                ct.obligatoire(&tc.code().to_ascii_lowercase())?,
                "corrections_par_type",
            )?;
            corrections_par_type.insert(
                *tc,
                CompteurCorrection {
                    nb: e.entier("nb")?,
                    ttc: e.entier("ttc")?,
                },
            );
            e.terminer()?;
        }
        ct.terminer()?;
        cp.terminer()?;
        Ok(Agregats {
            ca,
            tva,
            natures,
            reglements,
            remises,
            compteurs: Compteurs {
                tickets,
                notes,
                tickets_hors_ligne,
                corrections_periodes_anterieures,
                corrections_par_type,
            },
        })
    }
}

/// Erreur du moteur de totaux.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurTotaux {
    /// Version du moteur inconnue de ce code.
    #[error("moteur de totaux v{0} non pris en charge")]
    MoteurInconnu(u16),
    /// Dépassement.
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
}

/// Agrège des tickets avec la version `moteur_v` du moteur (INV-CLO-01).
pub fn agreger<'a>(
    moteur_v: u16,
    tickets: impl IntoIterator<Item = &'a TicketCanonV1>,
) -> Result<Agregats, ErreurTotaux> {
    if !MOTEURS_PRIS_EN_CHARGE.contains(&moteur_v) {
        return Err(ErreurTotaux::MoteurInconnu(moteur_v));
    }
    let mut a = Agregats::vide();
    for t in tickets {
        a.ajouter_ticket(t)?;
    }
    Ok(a)
}
