// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Canon `CLOTURE` (`ClotureCanonV1`, CL § 8 ; MS § 3.4.8) et vérification des clôtures.
//!
//! - [`totaux`] : moteur unique de totaux (agrégation pure, additivité) ;
//! - [`ClotureCanonV1`] : Z journalier (J, couverture d'un intervalle de la chaîne), clôtures
//!   mensuelle (M) et d'exercice (A) qui **incluent** les clôtures inférieures (hash + Merkle) ;
//! - [`Perpetuel`] : grand total perpétuel, qui ne s'avance que par [`Perpetuel::avancer`]
//!   (INV-CLO-04 par construction, **aucune remise à zéro**, LEG-CLOT-03) ;
//! - [`verifier_z`] / [`verifier_cloture_superieure`] : recalcul normatif d'une clôture à partir
//!   des enregistrements scellés couverts ou des clôtures incluses (INV-CLO-01 à 13), pour
//!   l'auto-vérification avant scellement, l'ingestion et `tilo-verify`.
//!
//! Périmètre implémenté : clôtures de **source** (J, M, A). Les clôtures d'établissement et
//! d'assujetti (serveur) réutiliseront ces types (`Perimetre`), les champs `sources_manquantes`,
//! `rattrapage` et `report` restent à ajouter (README). Les rubriques `especes` et `sessions`
//! (CL § 3.4, § 8.2 ; INV-CLO-14) sont présentes dès qu'une période contient une session ou un
//! mouvement d'espèces, et omises sinon (rétrocompatibilité des clôtures sans session).

mod totaux;
mod verification;

pub use totaux::{
    Agregats, CompteurCorrection, Compteurs, ErreurTotaux, MOTEUR_V, MOTEURS_PRIS_EN_CHARGE,
    Remises, TotauxMoyen, TotauxNature, TvaCloture, agreger,
};
pub use verification::{IncoherenceCloture, verifier_cloture_superieure, verifier_z};

use std::collections::BTreeMap;

use crate::canon::{self, CANON_V, ValeurCanonique};
use crate::chaine::{EnregistrementScelle, ErreurScellement, EtatChaine, RefEnregistrement};
use crate::domaine::Mode;
use crate::hachage::Empreinte512;
use crate::jet::{RefOperateur, VersionLogicielle};
use crate::merkle;
use crate::numerotation::{NumDoc, Seq, Siren, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::schema::{Champs, ErreurSchema, Objet, entier_u64, invalide, somme, texte_valide};
use crate::session::{EspecesCloture, SessionCloture};
use crate::signature::Signataire;
use crate::temps::{DateMetier, Horodatage};
use crate::ticket::{
    Etablissement, Montants, NatureTicket, enumeration, lire_enum, lire_operateur, valeur_operateur,
};

/// Régime fiscal des clôtures (CGI art. 286 I 3° bis, `RegimeFiscal::id`).
pub const REGIME: &str = "FR-286-3BIS";

enumeration!(
    /// Niveau de clôture.
    Niveau {
        /// Journalière (Z).
        J = "J",
        /// Mensuelle.
        M = "M",
        /// Exercice.
        A = "A",
    }
);

enumeration!(
    /// Périmètre de la clôture (CL § 4).
    Perimetre {
        /// Une source (poste physique ou virtuel).
        Source = "SOURCE",
        /// Un établissement (serveur).
        Etablissement = "ETABLISSEMENT",
        /// L'assujetti (serveur).
        Assujetti = "ASSUJETTI",
    }
);

enumeration!(
    /// Mode de déclenchement (CL § 5.2).
    Declenchement {
        /// Manuel (opérateur habilité).
        Manuel = "MANUEL",
        /// Automatique à heure fixe.
        AutoHeureFixe = "AUTO_HEURE_FIXE",
        /// Secours (journée close non clôturée).
        Secours = "SECOURS",
        /// Cascade (M ou A à la suite d'un Z).
        Cascade = "CASCADE",
        /// Serveur.
        Serveur = "SERVEUR",
        /// Clôture groupée demandée par le back-office.
        Groupee = "GROUPEE",
    }
);

/// Cible de la clôture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cible {
    /// SIREN de l'assujetti.
    pub siren: Siren,
    /// SIRET (périmètres source et établissement).
    pub siret: Option<String>,
    /// Source (périmètre `SOURCE`).
    pub source_id: Option<SourceId>,
}

/// Exercice recopié (`exercice_version`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exercice {
    /// Identifiant (ex. `2027`).
    pub id: String,
    /// Premier jour.
    pub debut: DateMetier,
    /// Dernier jour (dernier jour d'un mois, D-CLO-08).
    pub fin: DateMetier,
}

/// Paramètres de clôture recopiés (Z journalier).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParametresCloture {
    /// Fuseau IANA.
    pub fuseau: String,
    /// Heure de coupure `HH:MM`.
    pub heure_coupure: String,
    /// Version des paramètres fiscaux.
    pub version_param: u32,
}

/// Plage de `num_doc` d'un type dans l'intervalle couvert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plage {
    /// Type d'enregistrement.
    pub type_enr: TypeEnr,
    /// Premier numéro.
    pub de: NumDoc,
    /// Dernier numéro.
    pub a: NumDoc,
}

/// Couverture d'un Z de source : intervalle contigu de la chaîne (INV-CLO-02, INV-CLO-03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Couverture {
    /// Première position couverte.
    pub seq_debut: Seq,
    /// Dernière position couverte (= position du Z − 1).
    pub seq_fin: Seq,
    /// `prev_hash` du premier enregistrement couvert.
    pub prev_hash_debut: Empreinte512,
    /// Hash du dernier enregistrement couvert.
    pub hash_fin: Empreinte512,
    /// Nombre d'enregistrements couverts.
    pub nb_enregistrements: u64,
    /// Plages de `num_doc` par type, triées par type.
    pub plages: Vec<Plage>,
    /// Racine de Merkle des hashes couverts, dans l'ordre des `seq`.
    pub merkle_racine: Empreinte512,
}

impl Couverture {
    /// Couverture d'une suite contiguë d'enregistrements d'une même source (non vide).
    pub fn depuis_enregistrements(
        enregistrements: &[EnregistrementScelle],
    ) -> Result<Couverture, ErreurCloture> {
        let (Some(premier), Some(dernier)) = (enregistrements.first(), enregistrements.last())
        else {
            return Err(incoherence("INV-CLO-02", "couverture vide"));
        };
        let source = &premier.en_tete.source_id;
        let mut plages: BTreeMap<TypeEnr, (NumDoc, NumDoc)> = BTreeMap::new();
        let mut precedent: Option<&EnregistrementScelle> = None;
        for e in enregistrements {
            if e.en_tete.source_id != *source {
                return Err(incoherence("INV-CLO-02", "sources mélangées"));
            }
            if let Some(p) = precedent
                && (p.en_tete.seq.succ().ok() != Some(e.en_tete.seq)
                    || e.en_tete.prev_hash != p.hash)
            {
                return Err(incoherence("INV-CLO-02", "intervalle non contigu"));
            }
            precedent = Some(e);
            let n = e.en_tete.num_doc;
            plages
                .entry(e.en_tete.type_enr.clone())
                .and_modify(|(de, a)| {
                    *de = (*de).min(n);
                    *a = (*a).max(n);
                })
                .or_insert((n, n));
        }
        let hashes: Vec<Empreinte512> = enregistrements.iter().map(|e| e.hash).collect();
        Ok(Couverture {
            seq_debut: premier.en_tete.seq,
            seq_fin: dernier.en_tete.seq,
            prev_hash_debut: premier.en_tete.prev_hash,
            hash_fin: dernier.hash,
            nb_enregistrements: u64::try_from(enregistrements.len()).unwrap_or(u64::MAX),
            plages: plages
                .into_iter()
                .map(|(type_enr, (de, a))| Plage { type_enr, de, a })
                .collect(),
            merkle_racine: merkle::racine(source.mode(), &hashes),
        })
    }
}

/// Clôture inférieure incluse dans une M ou une A (ordre des numéros, INV-CLO-08).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inclusion {
    /// Source de la clôture incluse.
    pub source_id: SourceId,
    /// Position.
    pub seq: Seq,
    /// Niveau.
    pub niveau: Niveau,
    /// Numéro par niveau.
    pub numero_niveau: u64,
    /// Premier jour couvert.
    pub date_debut: DateMetier,
    /// Dernier jour couvert.
    pub date_fin: DateMetier,
    /// Hash.
    pub hash: Empreinte512,
}

/// Référence à la clôture précédente du même niveau et du même périmètre (INV-CLO-11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Precedente {
    /// Position.
    pub seq: Seq,
    /// Numéro par niveau.
    pub numero_niveau: u64,
    /// Hash.
    pub hash: Empreinte512,
}

/// Grand total perpétuel (CL § 2), **jamais remis à zéro** (LEG-CLOT-03, TECH-CLOT-02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Perpetuel {
    /// Cumul signé TTC.
    pub ttc: i64,
    /// Cumul signé HT.
    pub ht: i64,
    /// Cumul signé TVA.
    pub tva: i64,
    /// Cumul des valeurs absolues TTC (non décroissant).
    pub abs_ttc: i64,
    /// Cumul des ventes (≥ 0).
    pub ventes_ttc: i64,
    /// Cumul des annulations (≤ 0).
    pub annulations_ttc: i64,
    /// Cumul des retours (≤ 0).
    pub retours_ttc: i64,
    /// Nombre de tickets.
    pub nb_tickets: i64,
    /// Date de mise en service du périmètre.
    pub mise_en_service: DateMetier,
}

impl Perpetuel {
    /// Perpétuel de départ d'un périmètre mis en service (première clôture : `precedente` absente).
    #[must_use]
    pub const fn initial(mise_en_service: DateMetier) -> Self {
        Perpetuel {
            ttc: 0,
            ht: 0,
            tva: 0,
            abs_ttc: 0,
            ventes_ttc: 0,
            annulations_ttc: 0,
            retours_ttc: 0,
            nb_tickets: 0,
            mise_en_service,
        }
    }

    /// Seule façon d'avancer un perpétuel : ajoute le grand total de la période (INV-CLO-04).
    /// Il n'existe aucune fonction de remise à zéro.
    pub fn avancer(&self, periode: &Agregats) -> Result<Perpetuel, ErreurSchema> {
        Ok(Perpetuel {
            ttc: somme(self.ttc, periode.ca.ttc)?,
            ht: somme(self.ht, periode.ca.ht)?,
            tva: somme(self.tva, periode.ca.tva)?,
            abs_ttc: somme(self.abs_ttc, periode.abs_ttc()?)?,
            ventes_ttc: somme(self.ventes_ttc, periode.ttc_nature(NatureTicket::Vente))?,
            annulations_ttc: somme(
                self.annulations_ttc,
                periode.ttc_nature(NatureTicket::Annulation),
            )?,
            retours_ttc: somme(self.retours_ttc, periode.ttc_nature(NatureTicket::Retour))?,
            nb_tickets: somme(self.nb_tickets, periode.nb_tickets()?)?,
            mise_en_service: self.mise_en_service,
        })
    }

    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ent("ttc", self.ttc)
            .ent("ht", self.ht)
            .ent("tva", self.tva)
            .ent("abs_ttc", self.abs_ttc)
            .ent("ventes_ttc", self.ventes_ttc)
            .ent("annulations_ttc", self.annulations_ttc)
            .ent("retours_ttc", self.retours_ttc)
            .ent("nb_tickets", self.nb_tickets)
            .ch("mise_en_service", &self.mise_en_service.en_texte())
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Perpetuel, ErreurSchema> {
        let p = Perpetuel {
            ttc: c.entier("ttc")?,
            ht: c.entier("ht")?,
            tva: c.entier("tva")?,
            abs_ttc: c.entier("abs_ttc")?,
            ventes_ttc: c.entier("ventes_ttc")?,
            annulations_ttc: c.entier("annulations_ttc")?,
            retours_ttc: c.entier("retours_ttc")?,
            nb_tickets: c.entier("nb_tickets")?,
            mise_en_service: c.date("mise_en_service")?,
        };
        c.terminer()?;
        Ok(p)
    }
}

/// Cumul à date (HT, TTC).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cumul {
    /// HT.
    pub ht: i64,
    /// TTC.
    pub ttc: i64,
}

/// Cumuls à date (CL § 2, INV-CLO-10) : J → mois et exercice ; M → exercice ; A → aucun.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CumulsADate {
    /// Depuis le début du mois.
    pub mois: Option<Cumul>,
    /// Depuis le début de l'exercice.
    pub exercice: Option<Cumul>,
}

impl CumulsADate {
    /// Calcule les cumuls d'une clôture à partir de la précédente du même niveau (INV-CLO-10).
    pub fn calculer(
        niveau: Niveau,
        date_fin: DateMetier,
        exercice: &Exercice,
        precedente: Option<&ClotureCanonV1>,
        gt: &Montants,
    ) -> Result<CumulsADate, ErreurSchema> {
        let reprise = |prendre: fn(&CumulsADate) -> Option<Cumul>,
                       garde: bool|
         -> Result<Cumul, ErreurSchema> {
            let base = precedente
                .filter(|_| garde)
                .and_then(|p| prendre(&p.cumuls_a_date))
                .unwrap_or_default();
            Ok(Cumul {
                ht: somme(base.ht, gt.ht)?,
                ttc: somme(base.ttc, gt.ttc)?,
            })
        };
        let meme_mois = precedente.is_some_and(|p| p.date_fin.meme_mois(date_fin));
        let meme_exercice = precedente.is_some_and(|p| p.exercice.id == exercice.id);
        Ok(match niveau {
            Niveau::J => CumulsADate {
                mois: Some(reprise(|c| c.mois, meme_mois)?),
                exercice: Some(reprise(|c| c.exercice, meme_exercice)?),
            },
            Niveau::M => CumulsADate {
                mois: None,
                exercice: Some(reprise(|c| c.exercice, meme_exercice)?),
            },
            Niveau::A => CumulsADate::default(),
        })
    }
}

/// Canon `CLOTURE`, `canon_v = 1` (**provisoire**, D-CERT-03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClotureCanonV1 {
    /// Mode (formation ⇔ source `F-*`).
    pub mode: Mode,
    /// Niveau.
    pub niveau: Niveau,
    /// Périmètre.
    pub perimetre: Perimetre,
    /// Cible.
    pub cible: Cible,
    /// Établissement recopié.
    pub etablissement: Etablissement,
    /// Numéro par niveau (« Z n° 412 »).
    pub numero_niveau: u64,
    /// Premier jour couvert.
    pub date_debut: DateMetier,
    /// Dernier jour couvert.
    pub date_fin: DateMetier,
    /// Exercice.
    pub exercice: Exercice,
    /// Paramètres (Z journalier).
    pub parametres: Option<ParametresCloture>,
    /// Déclenchement.
    pub declenchement: Declenchement,
    /// Opérateur (déclenchement manuel ou secours confirmé).
    pub operateur: Option<RefOperateur>,
    /// Instant d'émission.
    pub horodatage: Horodatage,
    /// Décalage local en minutes.
    pub tz_min: i16,
    /// Version du moteur de totaux.
    pub moteur_v: u16,
    /// Couverture (Z de source).
    pub couverture: Option<Couverture>,
    /// Clôtures incluses (M, A), avec leur racine de Merkle.
    pub inclusions: Option<(Vec<Inclusion>, Empreinte512)>,
    /// Agrégats de la période.
    pub agregats: Agregats,
    /// Rubrique espèces (fond, encaissé, mouvements, attendu, compté, écart ; CL § 3.4), jamais
    /// additionnée au CA. Absente si la période ne contient ni session ni mouvement d'espèces.
    pub especes: Option<EspecesCloture>,
    /// Sessions de caisse fermées dans l'intervalle (Z de source seulement, INV-CLO-14).
    pub sessions: Option<Vec<SessionCloture>>,
    /// Grand total de la période (= CA, champ explicite exigé par BOI § 170).
    pub gt_periode: Montants,
    /// Cumuls à date.
    pub cumuls_a_date: CumulsADate,
    /// Grand total perpétuel.
    pub perpetuel: Perpetuel,
    /// Clôture précédente du même niveau.
    pub precedente: Option<Precedente>,
    /// Jeu de référentiel en vigueur (Z journalier).
    pub referentiel_hash: Option<Empreinte512>,
    /// Version logicielle (CLAUDE.md règle 10).
    pub version_logicielle: VersionLogicielle,
}

/// Erreurs du canon `CLOTURE`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurCloture {
    /// Schéma.
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
    /// Moteur de totaux.
    #[error(transparent)]
    Totaux(#[from] ErreurTotaux),
    /// Règle ou invariant violé.
    #[error("{invariant} : {detail}")]
    Incoherence {
        /// Identifiant d'invariant.
        invariant: &'static str,
        /// Détail.
        detail: String,
    },
    /// Échec du scellement.
    #[error(transparent)]
    Scellement(#[from] ErreurScellement),
}

pub(crate) fn incoherence(invariant: &'static str, detail: impl Into<String>) -> ErreurCloture {
    ErreurCloture::Incoherence {
        invariant,
        detail: detail.into(),
    }
}

fn exiger(c: bool, invariant: &'static str, detail: &str) -> Result<(), ErreurCloture> {
    if c {
        Ok(())
    } else {
        Err(incoherence(invariant, detail))
    }
}

impl ClotureCanonV1 {
    /// Contrôles de forme d'une clôture isolée (sans les enregistrements couverts).
    pub fn valider(&self) -> Result<(), ErreurCloture> {
        if let Some(s) = &self.cible.source_id {
            exiger(
                s.mode() == self.mode,
                "INV-CLO-13",
                "mode incohérent avec la source",
            )?;
        }
        exiger(
            (self.perimetre == Perimetre::Source) == self.cible.source_id.is_some(),
            "CL-8.2",
            "cible.source_id réservé au périmètre SOURCE",
        )?;
        exiger(
            self.cible.siren == self.etablissement.siren,
            "CL-8.2",
            "SIREN de la cible ≠ établissement",
        )?;
        exiger(
            (-720..=840).contains(&self.tz_min),
            "MS-4.1",
            "tz_min hors de −720..=840",
        )?;
        exiger(self.numero_niveau >= 1, "INV-CLO-11", "numero_niveau ≥ 1")?;
        exiger(
            self.date_debut <= self.date_fin,
            "CL-8.2",
            "date_debut > date_fin",
        )?;
        exiger(
            self.exercice.debut <= self.exercice.fin
                && self.exercice.debut <= self.date_debut
                && self.date_fin <= self.exercice.fin
                && texte_valide(&self.exercice.id, 32),
            "CL-4.5",
            "période hors de l'exercice",
        )?;
        let forme_ok = match self.niveau {
            Niveau::J => {
                self.date_debut == self.date_fin
                    && self.couverture.is_some()
                    && self.inclusions.is_none()
                    && self.cumuls_a_date.mois.is_some()
                    && self.cumuls_a_date.exercice.is_some()
            }
            Niveau::M => {
                self.date_debut == self.date_debut.premier_du_mois()
                    && self.date_fin == self.date_debut.dernier_du_mois()
                    && self.couverture.is_none()
                    && self.inclusions.is_some()
                    && self.cumuls_a_date.mois.is_none()
                    && self.cumuls_a_date.exercice.is_some()
            }
            Niveau::A => {
                self.date_debut == self.exercice.debut
                    && self.date_fin == self.exercice.fin
                    && self.couverture.is_none()
                    && self.inclusions.is_some()
                    && self.cumuls_a_date == CumulsADate::default()
            }
        };
        exiger(forme_ok, "CL-8.2", "champs incohérents avec le niveau")?;
        exiger(
            self.perimetre == Perimetre::Source || self.couverture.is_none(),
            "CL-4.1",
            "une clôture serveur n'agrège que des clôtures",
        )?;
        exiger(
            self.gt_periode == self.agregats.ca,
            "LEG-CLOT-02",
            "gt_periode ≠ CA",
        )?;
        exiger(
            self.niveau == Niveau::J || self.sessions.is_none(),
            "CL-8.2",
            "sessions[] réservé au Z journalier",
        )?;
        exiger(
            self.especes
                .as_ref()
                .is_none_or(EspecesCloture::est_coherente),
            "CL-3.4",
            "rubrique espèces incohérente",
        )?;
        exiger(
            self.niveau != Niveau::J || self.especes.is_some() == self.sessions.is_some(),
            "INV-CLO-14",
            "especes et sessions vont ensemble dans un Z",
        )?;
        if let (Some(e), Some(s)) = (&self.especes, &self.sessions) {
            let forcees = s.iter().filter(|x| x.forcee).count();
            exiger(
                usize::try_from(e.nb_sessions).ok() == Some(s.len())
                    && usize::try_from(e.nb_sessions_forcees).ok() == Some(forcees),
                "INV-CLO-14",
                "compteurs de sessions ≠ sessions[]",
            )?;
        }
        if let Some(e) = verification::coherence_agregats(&self.agregats)
            .into_iter()
            .next()
        {
            return Err(ErreurCloture::Incoherence {
                invariant: e.invariant,
                detail: e.detail,
            });
        }
        let p = &self.perpetuel;
        exiger(
            p.abs_ttc >= p.ttc.saturating_abs()
                && p.ventes_ttc >= 0
                && p.annulations_ttc <= 0
                && p.retours_ttc <= 0
                && p.nb_tickets >= 0
                && p.mise_en_service <= self.date_fin,
            "INV-CLO-05",
            "perpétuel incohérent",
        )?;
        exiger(
            self.precedente.is_some() || self.numero_niveau == 1,
            "INV-CLO-11",
            "première clôture d'un niveau : numero_niveau = 1",
        )
    }

    /// Valeur canonique `ClotureCanonV1`.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut o = Objet::new();
        o.ch("t", TypeEnr::CLOTURE.as_str())
            .ent("v", i64::from(CANON_V))
            .ch("mode", self.mode.code())
            .ch("regime", REGIME)
            .ch("niveau", self.niveau.code())
            .ch("perimetre", self.perimetre.code())
            .val(
                "cible",
                Objet::new()
                    .ch("siren", self.cible.siren.as_str())
                    .opt_ch("siret", self.cible.siret.as_deref())
                    .opt_ch(
                        "source_id",
                        self.cible.source_id.as_ref().map(SourceId::as_str),
                    )
                    .fin(),
            )
            .val("etablissement", self.etablissement.valeur())
            .val("numero_niveau", entier_u64(self.numero_niveau))
            .ch("date_debut", &self.date_debut.en_texte())
            .ch("date_fin", &self.date_fin.en_texte())
            .val(
                "exercice",
                Objet::new()
                    .ch("id", &self.exercice.id)
                    .ch("debut", &self.exercice.debut.en_texte())
                    .ch("fin", &self.exercice.fin.en_texte())
                    .fin(),
            )
            .opt_val(
                "parametres",
                self.parametres.as_ref().map(|p| {
                    Objet::new()
                        .ch("fuseau", &p.fuseau)
                        .ch("heure_coupure", &p.heure_coupure)
                        .ent("version_param", i64::from(p.version_param))
                        .fin()
                }),
            )
            .ch("declenchement", self.declenchement.code())
            .opt_val("operateur", self.operateur.as_ref().map(valeur_operateur))
            .ch("horodatage", &self.horodatage.en_rfc3339())
            .ent("tz_min", i64::from(self.tz_min))
            .ent("moteur_v", i64::from(self.moteur_v))
            .opt_val(
                "couverture",
                self.couverture.as_ref().map(|c| {
                    Objet::new()
                        .val("seq_debut", entier_u64(c.seq_debut.get()))
                        .val("seq_fin", entier_u64(c.seq_fin.get()))
                        .ch("prev_hash_debut", &c.prev_hash_debut.en_hex())
                        .ch("hash_fin", &c.hash_fin.en_hex())
                        .val("nb_enregistrements", entier_u64(c.nb_enregistrements))
                        .val(
                            "plages",
                            ValeurCanonique::Tableau(
                                c.plages
                                    .iter()
                                    .map(|p| {
                                        Objet::new()
                                            .ch("type_enr", p.type_enr.as_str())
                                            .val("de", entier_u64(p.de.get()))
                                            .val("a", entier_u64(p.a.get()))
                                            .fin()
                                    })
                                    .collect(),
                            ),
                        )
                        .ch("merkle_racine", &c.merkle_racine.en_hex())
                        .fin()
                }),
            )
            .val("gt_periode", self.gt_periode.valeur())
            .val(
                "cumuls_a_date",
                Objet::new()
                    .opt_val(
                        "mois",
                        self.cumuls_a_date
                            .mois
                            .map(|c| Objet::new().ent("ht", c.ht).ent("ttc", c.ttc).fin()),
                    )
                    .opt_val(
                        "exercice",
                        self.cumuls_a_date
                            .exercice
                            .map(|c| Objet::new().ent("ht", c.ht).ent("ttc", c.ttc).fin()),
                    )
                    .fin(),
            )
            .val("perpetuel", self.perpetuel.valeur())
            .opt_val(
                "precedente",
                self.precedente.as_ref().map(|p| {
                    Objet::new()
                        .val("seq", entier_u64(p.seq.get()))
                        .val("numero_niveau", entier_u64(p.numero_niveau))
                        .ch("hash", &p.hash.en_hex())
                        .fin()
                }),
            )
            .opt_ch(
                "referentiel_hash",
                self.referentiel_hash
                    .as_ref()
                    .map(Empreinte512::en_hex)
                    .as_deref(),
            )
            .ch("version_logicielle", self.version_logicielle.as_str())
            .opt_val("especes", self.especes.as_ref().map(EspecesCloture::valeur))
            .opt_val(
                "sessions",
                self.sessions.as_ref().map(|l| {
                    ValeurCanonique::Tableau(l.iter().map(SessionCloture::valeur).collect())
                }),
            );
        if let Some((inclusions, racine)) = &self.inclusions {
            o.val(
                "inclusions",
                ValeurCanonique::Tableau(
                    inclusions
                        .iter()
                        .map(|i| {
                            Objet::new()
                                .ch("source_id", i.source_id.as_str())
                                .val("seq", entier_u64(i.seq.get()))
                                .ch("niveau", i.niveau.code())
                                .val("numero_niveau", entier_u64(i.numero_niveau))
                                .ch("date_debut", &i.date_debut.en_texte())
                                .ch("date_fin", &i.date_fin.en_texte())
                                .ch("hash", &i.hash.en_hex())
                                .fin()
                        })
                        .collect(),
                ),
            )
            .ch("merkle_racine", &racine.en_hex());
        }
        self.agregats.ecrire(&mut o);
        o.fin()
    }

    /// Octets canoniques (valide d'abord la clôture).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurCloture> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon `CLOTURE` (strict). Ne valide pas : appeler [`ClotureCanonV1::valider`].
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "cloture")?;
        if c.chaine("t")? != TypeEnr::CLOTURE.as_str() {
            return Err(invalide("t", "CLOTURE attendu"));
        }
        if c.entier("v")? != i64::from(CANON_V) {
            return Err(invalide("v", "version de canon non prise en charge"));
        }
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or_else(|| invalide("mode", mode_texte))?;
        if c.chaine("regime")? != REGIME {
            return Err(invalide("regime", "FR-286-3BIS attendu"));
        }
        let niveau = lire_enum(&mut c, "niveau", Niveau::depuis_code)?;
        let perimetre = lire_enum(&mut c, "perimetre", Perimetre::depuis_code)?;
        let mut ci = c.objet("cible")?;
        let cible = Cible {
            siren: Siren::nouveau(&ci.chaine("siren")?)?,
            siret: ci.chaine_opt("siret")?,
            source_id: ci
                .chaine_opt("source_id")?
                .map(|s| SourceId::nouveau(&s))
                .transpose()?,
        };
        ci.terminer()?;
        let etablissement = Etablissement::lire(c.objet("etablissement")?)?;
        let numero_niveau = c.naturel("numero_niveau")?;
        let date_debut = c.date("date_debut")?;
        let date_fin = c.date("date_fin")?;
        let mut ex = c.objet("exercice")?;
        let exercice = Exercice {
            id: ex.chaine("id")?,
            debut: ex.date("debut")?,
            fin: ex.date("fin")?,
        };
        ex.terminer()?;
        let parametres = match c.objet_opt("parametres")? {
            None => None,
            Some(mut p) => {
                let r = ParametresCloture {
                    fuseau: p.chaine("fuseau")?,
                    heure_coupure: p.chaine("heure_coupure")?,
                    version_param: p.naturel("version_param")?,
                };
                p.terminer()?;
                Some(r)
            }
        };
        let declenchement = lire_enum(&mut c, "declenchement", Declenchement::depuis_code)?;
        let operateur = c.objet_opt("operateur")?.map(lire_operateur).transpose()?;
        let horodatage = c.horodatage("horodatage")?;
        let tz_min = c
            .entier("tz_min")
            .and_then(|n| i16::try_from(n).map_err(|_| invalide("tz_min", "hors plage")))?;
        let moteur_v = c.naturel("moteur_v")?;
        let couverture = match c.objet_opt("couverture")? {
            None => None,
            Some(mut k) => {
                let plages = k
                    .tableau("plages")?
                    .into_iter()
                    .map(|v| {
                        let mut p = Champs::depuis(v, "plages")?;
                        let plage = Plage {
                            type_enr: TypeEnr::nouveau(&p.chaine("type_enr")?)?,
                            de: NumDoc::depuis_lecture(p.naturel("de")?)?,
                            a: NumDoc::depuis_lecture(p.naturel("a")?)?,
                        };
                        p.terminer()?;
                        Ok(plage)
                    })
                    .collect::<Result<Vec<_>, ErreurSchema>>()?;
                let r = Couverture {
                    seq_debut: k.seq("seq_debut")?,
                    seq_fin: k.seq("seq_fin")?,
                    prev_hash_debut: k.empreinte("prev_hash_debut")?,
                    hash_fin: k.empreinte("hash_fin")?,
                    nb_enregistrements: k.naturel("nb_enregistrements")?,
                    plages,
                    merkle_racine: k.empreinte("merkle_racine")?,
                };
                k.terminer()?;
                Some(r)
            }
        };
        let gt_periode = Montants::depuis_valeur(c.objet("gt_periode")?)?;
        let mut cu = c.objet("cumuls_a_date")?;
        let lire_cumul = |v: Option<Champs>| -> Result<Option<Cumul>, ErreurSchema> {
            match v {
                None => Ok(None),
                Some(mut x) => {
                    let r = Cumul {
                        ht: x.entier("ht")?,
                        ttc: x.entier("ttc")?,
                    };
                    x.terminer()?;
                    Ok(Some(r))
                }
            }
        };
        let cumuls_a_date = CumulsADate {
            mois: lire_cumul(cu.objet_opt("mois")?)?,
            exercice: lire_cumul(cu.objet_opt("exercice")?)?,
        };
        cu.terminer()?;
        let perpetuel = Perpetuel::lire(c.objet("perpetuel")?)?;
        let precedente = match c.objet_opt("precedente")? {
            None => None,
            Some(mut p) => {
                let r = Precedente {
                    seq: p.seq("seq")?,
                    numero_niveau: p.naturel("numero_niveau")?,
                    hash: p.empreinte("hash")?,
                };
                p.terminer()?;
                Some(r)
            }
        };
        let referentiel_hash = c.empreinte_opt("referentiel_hash")?;
        let version_logicielle = VersionLogicielle::nouvelle(&c.chaine("version_logicielle")?)
            .map_err(|e| invalide("version_logicielle", e.to_string()))?;
        let inclusions = match c.tableau_opt("inclusions")? {
            None => None,
            Some(elements) => {
                let liste = elements
                    .into_iter()
                    .map(|v| {
                        let mut i = Champs::depuis(v, "inclusions")?;
                        let r = Inclusion {
                            source_id: i.source("source_id")?,
                            seq: i.seq("seq")?,
                            niveau: lire_enum(&mut i, "niveau", Niveau::depuis_code)?,
                            numero_niveau: i.naturel("numero_niveau")?,
                            date_debut: i.date("date_debut")?,
                            date_fin: i.date("date_fin")?,
                            hash: i.empreinte("hash")?,
                        };
                        i.terminer()?;
                        Ok(r)
                    })
                    .collect::<Result<Vec<_>, ErreurSchema>>()?;
                Some((liste, c.empreinte("merkle_racine")?))
            }
        };
        let especes = c
            .objet_opt("especes")?
            .map(EspecesCloture::lire)
            .transpose()?;
        let sessions = c
            .tableau_opt("sessions")?
            .map(|l| {
                l.into_iter()
                    .map(|v| SessionCloture::lire(Champs::depuis(v, "sessions")?))
                    .collect::<Result<Vec<_>, ErreurSchema>>()
            })
            .transpose()?;
        let agregats = Agregats::lire(&mut c)?;
        c.terminer()?;
        Ok(ClotureCanonV1 {
            mode,
            niveau,
            perimetre,
            cible,
            etablissement,
            numero_niveau,
            date_debut,
            date_fin,
            exercice,
            parametres,
            declenchement,
            operateur,
            horodatage,
            tz_min,
            moteur_v,
            couverture,
            inclusions,
            agregats,
            especes,
            sessions,
            gt_periode,
            cumuls_a_date,
            perpetuel,
            precedente,
            referentiel_hash,
            version_logicielle,
        })
    }
}

/// Clôture relue d'un enregistrement scellé, avec sa référence cryptographique.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClotureScellee {
    /// Contenu.
    pub cloture: ClotureCanonV1,
    /// Référence (source, seq, hash).
    pub reference: RefEnregistrement,
}

impl ClotureScellee {
    /// Relit une clôture scellée (type `CLOTURE` exigé, cible = source de la chaîne).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurCloture> {
        if enr.en_tete.type_enr != TypeEnr::CLOTURE {
            return Err(invalide("type_enr", "CLOTURE attendu").into());
        }
        let cloture = ClotureCanonV1::depuis_canon(&enr.canon)?;
        if cloture
            .cible
            .source_id
            .as_ref()
            .is_some_and(|s| *s != enr.en_tete.source_id)
        {
            return Err(incoherence("INV-CLO-13", "cible ≠ source de la chaîne"));
        }
        Ok(ClotureScellee {
            cloture,
            reference: enr.reference(),
        })
    }

    /// Entrée `inclusions[]` de cette clôture.
    #[must_use]
    pub fn inclusion(&self) -> Inclusion {
        Inclusion {
            source_id: self.reference.source_id.clone(),
            seq: self.reference.seq,
            niveau: self.cloture.niveau,
            numero_niveau: self.cloture.numero_niveau,
            date_debut: self.cloture.date_debut,
            date_fin: self.cloture.date_fin,
            hash: self.reference.hash,
        }
    }

    /// Champ `precedente` de la clôture suivante du même niveau.
    #[must_use]
    pub fn comme_precedente(&self) -> Precedente {
        Precedente {
            seq: self.reference.seq,
            numero_niveau: self.cloture.numero_niveau,
            hash: self.reference.hash,
        }
    }
}

/// Valide et scelle une clôture dans la chaîne de sa source. Ne modifie pas l'état.
pub fn sceller_cloture(
    etat: &EtatChaine,
    cloture: &ClotureCanonV1,
    politique: &PolitiqueVerification,
    signataires: &[&dyn Signataire],
) -> Result<EnregistrementScelle, ErreurCloture> {
    if cloture.cible.source_id.as_ref() != Some(etat.source_id()) {
        return Err(incoherence(
            "INV-CLO-13",
            "clôture présentée à la chaîne d'une autre source",
        ));
    }
    let canon = cloture.canoniser()?;
    Ok(etat.sceller(TypeEnr::CLOTURE, canon, politique, signataires)?)
}
