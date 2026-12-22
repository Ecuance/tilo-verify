// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Numérotation sans trou et identifiants (MS § 3.2, INA § 5 et § 10.1).
//!
//! `Seq` et `NumDoc` n'ont pas d'arithmétique publique : on ne peut qu'obtenir le successeur
//! (I-INA-16). La seule conversion depuis un entier est [`Seq::depuis_lecture`], réservée à la
//! lecture de données dont la contiguïté est ensuite vérifiée. Borne : 2^53 − 1 (borne des
//! entiers canoniques, MS § 4.1 règle 3). CLAUDE.md règle 8, LEG-INALT-03, INV-INALT-03.

use core::num::NonZeroU64;
use std::borrow::Cow;

use crate::domaine::Mode;

/// Borne supérieure d'un compteur (2^53 − 1).
pub const BORNE_COMPTEUR: u64 = 9_007_199_254_740_991;

/// Erreurs de numérotation et d'identifiants.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurNumerotation {
    /// Le successeur dépasserait la borne canonique.
    #[error("dépassement de capacité du compteur (borne canonique 2^53 − 1)")]
    Depassement,
    /// Valeur nulle ou hors borne.
    #[error("valeur de compteur invalide : {valeur} (attendu de 1 à 2^53 − 1)")]
    CompteurInvalide {
        /// Valeur lue.
        valeur: u64,
    },
    /// Identifiant de source mal formé.
    #[error("identifiant de source invalide : {valeur:?}")]
    SourceInvalide {
        /// Valeur reçue.
        valeur: String,
    },
    /// Type d'enregistrement mal formé.
    #[error("type d'enregistrement invalide : {valeur:?}")]
    TypeInvalide {
        /// Valeur reçue.
        valeur: String,
    },
    /// Identifiant de politique mal formé.
    #[error("identifiant de politique invalide : {valeur:?}")]
    PolitiqueInvalide {
        /// Valeur reçue.
        valeur: String,
    },
    /// SIREN mal formé.
    #[error("SIREN invalide : {valeur:?} (9 chiffres attendus)")]
    SirenInvalide {
        /// Valeur reçue.
        valeur: String,
    },
}

fn compteur(valeur: u64) -> Result<NonZeroU64, ErreurNumerotation> {
    if valeur > BORNE_COMPTEUR {
        return Err(ErreurNumerotation::CompteurInvalide { valeur });
    }
    NonZeroU64::new(valeur).ok_or(ErreurNumerotation::CompteurInvalide { valeur })
}

fn successeur(valeur: NonZeroU64) -> Result<NonZeroU64, ErreurNumerotation> {
    let suivant = valeur
        .get()
        .checked_add(1)
        .ok_or(ErreurNumerotation::Depassement)?;
    if suivant > BORNE_COMPTEUR {
        return Err(ErreurNumerotation::Depassement);
    }
    NonZeroU64::new(suivant).ok_or(ErreurNumerotation::Depassement)
}

/// Position dans la chaîne d'une source (≥ 1), tous types d'enregistrement confondus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Seq(NonZeroU64);

impl Seq {
    /// Première position d'une chaîne.
    pub const PREMIER: Seq = Seq(NonZeroU64::MIN);

    /// Construit un `Seq` depuis une valeur lue (base, archive, lot) : la contiguïté doit
    /// ensuite être vérifiée (`chaine::verifier_chaine`).
    pub fn depuis_lecture(valeur: u64) -> Result<Self, ErreurNumerotation> {
        compteur(valeur).map(Seq)
    }

    /// Successeur, borné à 2^53 − 1.
    pub fn succ(self) -> Result<Self, ErreurNumerotation> {
        successeur(self.0).map(Seq)
    }

    /// Valeur entière.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl core::fmt::Display for Seq {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Numéro de document sans trou par (source, type d'enregistrement) : n° de ticket, de Z…
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NumDoc(NonZeroU64);

impl NumDoc {
    /// Premier numéro d'un type dans une source.
    pub const PREMIER: NumDoc = NumDoc(NonZeroU64::MIN);

    /// Construit un `NumDoc` depuis une valeur lue (contiguïté vérifiée ensuite).
    pub fn depuis_lecture(valeur: u64) -> Result<Self, ErreurNumerotation> {
        compteur(valeur).map(NumDoc)
    }

    /// Successeur, borné à 2^53 − 1.
    pub fn succ(self) -> Result<Self, ErreurNumerotation> {
        successeur(self.0).map(NumDoc)
    }

    /// Valeur entière.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl core::fmt::Display for NumDoc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Nature d'une source, déduite de son identifiant (MS § 3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NatureSource {
    /// Poste physique `P-<etab>-<poste>` (chaîne « P » du catalogue JET).
    Poste,
    /// Poste virtuel web `WEB-<site>` ou `WEB-<site>-<n>` (chaîne « W »).
    Web,
    /// Serveur pour un établissement `SRV-<etab>` (chaîne « S »).
    ServeurEtablissement,
    /// Serveur, niveau assujetti `SRV-A` (chaîne « A »).
    ServeurAssujetti,
    /// Poste en mode formation `F-<etab>-<poste>` (base séparée ; décision D-CLO-10 a).
    Formation,
}

impl NatureSource {
    /// Code inscrit dans la genèse (hypothèse : la conception ne fixe pas ces libellés).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            NatureSource::Poste => "POSTE",
            NatureSource::Web => "WEB",
            NatureSource::ServeurEtablissement => "SRV_ETAB",
            NatureSource::ServeurAssujetti => "SRV_ASSUJETTI",
            NatureSource::Formation => "FORMATION",
        }
    }

    /// Mode de la source : seules les sources `F-*` sont en formation.
    #[must_use]
    pub const fn mode(self) -> Mode {
        match self {
            NatureSource::Formation => Mode::Formation,
            _ => Mode::Reel,
        }
    }
}

/// Segment d'identifiant : 1 à 16 caractères `[A-Z0-9]` (le suffixe de génération d'une source
/// successeur, ex. `P03B`, en fait partie ; décision D-INA-10 : 8 chiffres minimum + suffixe).
fn segment_valide(segment: &str) -> bool {
    (1..=16).contains(&segment.len())
        && segment
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn analyser_source(valeur: &str) -> Option<NatureSource> {
    if valeur == "SRV-A" {
        return Some(NatureSource::ServeurAssujetti);
    }
    let parties: Vec<&str> = valeur.split('-').collect();
    match parties.as_slice() {
        ["P", etab, poste] if segment_valide(etab) && segment_valide(poste) => {
            Some(NatureSource::Poste)
        }
        // Décision D-CLO-10 a : préfixe F- pour les sources formation.
        ["F", etab, poste] if segment_valide(etab) && segment_valide(poste) => {
            Some(NatureSource::Formation)
        }
        ["WEB", site] if segment_valide(site) => Some(NatureSource::Web),
        ["WEB", site, n]
            if segment_valide(site)
                && (1..=6).contains(&n.len())
                && n.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some(NatureSource::Web)
        }
        ["SRV", etab] if segment_valide(etab) && *etab != "A" => {
            Some(NatureSource::ServeurEtablissement)
        }
        _ => None,
    }
}

/// Identifiant de source validé : `P-<etab>-<poste>`, `WEB-<site>[-<n>]`, `SRV-<etab>`, `SRV-A`,
/// `F-<etab>-<poste>`. Un identifiant n'est jamais réattribué (MS § 3.2).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId {
    valeur: Box<str>,
    nature: NatureSource,
}

impl SourceId {
    /// Valide et construit un identifiant de source.
    pub fn nouveau(valeur: &str) -> Result<Self, ErreurNumerotation> {
        let nature = analyser_source(valeur).ok_or_else(|| ErreurNumerotation::SourceInvalide {
            valeur: valeur.to_owned(),
        })?;
        Ok(SourceId {
            valeur: valeur.into(),
            nature,
        })
    }

    /// Texte de l'identifiant.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.valeur
    }

    /// Nature de la source.
    #[must_use]
    pub const fn nature(&self) -> NatureSource {
        self.nature
    }

    /// Mode de la source (formation si `F-*`).
    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.nature.mode()
    }
}

impl core::fmt::Display for SourceId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.valeur)
    }
}

/// Type d'enregistrement (`type_enr`, MS § 3.4) : 1 à 32 caractères `[A-Z][A-Z0-9_]*`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeEnr(Cow<'static, str>);

impl TypeEnr {
    /// Justificatif de vente.
    pub const TICKET: TypeEnr = TypeEnr(Cow::Borrowed("TICKET"));
    /// Facture.
    pub const FACTURE: TypeEnr = TypeEnr(Cow::Borrowed("FACTURE"));
    /// Impression (original, duplicata, échec).
    pub const IMPRESSION: TypeEnr = TypeEnr(Cow::Borrowed("IMPRESSION"));
    /// Événement du journal des événements techniques.
    pub const JET: TypeEnr = TypeEnr(Cow::Borrowed("JET"));
    /// Clôture (Z journalier, mensuel, exercice).
    pub const CLOTURE: TypeEnr = TypeEnr(Cow::Borrowed("CLOTURE"));
    /// Ouverture de session de caisse.
    pub const SESSION_OUVERTURE: TypeEnr = TypeEnr(Cow::Borrowed("SESSION_OUVERTURE"));
    /// Fermeture de session de caisse.
    pub const SESSION_FERMETURE: TypeEnr = TypeEnr(Cow::Borrowed("SESSION_FERMETURE"));
    /// Comptage intermédiaire d'une session de caisse.
    pub const COMPTAGE: TypeEnr = TypeEnr(Cow::Borrowed("COMPTAGE"));
    /// Mouvement d'espèces.
    pub const MOUVEMENT_ESPECES: TypeEnr = TypeEnr(Cow::Borrowed("MOUVEMENT_ESPECES"));
    /// Archive.
    pub const ARCHIVE: TypeEnr = TypeEnr(Cow::Borrowed("ARCHIVE"));
    /// Export de contrôle.
    pub const EXPORT: TypeEnr = TypeEnr(Cow::Borrowed("EXPORT"));
    /// Tentative de paiement électronique (TPE, MS § 3.4.4, F-PAI-04).
    pub const PAIEMENT_TENTATIVE: TypeEnr = TypeEnr(Cow::Borrowed("PAIEMENT_TENTATIVE"));
    /// Politique de scellement et de vérification.
    pub const POLITIQUE: TypeEnr = TypeEnr(Cow::Borrowed("POLITIQUE"));

    /// Valide et construit un type d'enregistrement.
    pub fn nouveau(valeur: &str) -> Result<Self, ErreurNumerotation> {
        let mut octets = valeur.bytes();
        let valide = (1..=32).contains(&valeur.len())
            && octets.next().is_some_and(|b| b.is_ascii_uppercase())
            && octets.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if valide {
            Ok(TypeEnr(Cow::Owned(valeur.to_owned())))
        } else {
            Err(ErreurNumerotation::TypeInvalide {
                valeur: valeur.to_owned(),
            })
        }
    }

    /// Texte du type.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for TypeEnr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifiant de politique de scellement et de vérification (ex. `POL-FR-2027-1`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolitiqueId(pub(crate) Box<str>);

impl PolitiqueId {
    /// Valide (1 à 64 caractères `[A-Z0-9-]`) et construit un identifiant de politique.
    pub fn nouveau(valeur: &str) -> Result<Self, ErreurNumerotation> {
        let valide = (1..=64).contains(&valeur.len())
            && valeur
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
        if valide {
            Ok(PolitiqueId(valeur.into()))
        } else {
            Err(ErreurNumerotation::PolitiqueInvalide {
                valeur: valeur.to_owned(),
            })
        }
    }

    /// Texte de l'identifiant.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl core::fmt::Display for PolitiqueId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// SIREN de l'assujetti (9 chiffres), inscrit dans la genèse de chaque source.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Siren(Box<str>);

impl Siren {
    /// Valide (9 chiffres ; la clé de Luhn n'est pas contrôlée à ce stade) et construit un SIREN.
    pub fn nouveau(valeur: &str) -> Result<Self, ErreurNumerotation> {
        if valeur.len() == 9 && valeur.bytes().all(|b| b.is_ascii_digit()) {
            Ok(Siren(valeur.into()))
        } else {
            Err(ErreurNumerotation::SirenInvalide {
                valeur: valeur.to_owned(),
            })
        }
    }

    /// Texte du SIREN.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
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
    use proptest::prelude::*;

    #[test]
    fn sources_valides_et_natures() {
        let cas = [
            ("P-E01-P03", NatureSource::Poste),
            ("P-E01-P03B", NatureSource::Poste),
            ("F-E01-P03", NatureSource::Formation),
            ("WEB-BOUTIQUE", NatureSource::Web),
            ("WEB-BOUTIQUE-2", NatureSource::Web),
            ("SRV-E01", NatureSource::ServeurEtablissement),
            ("SRV-A", NatureSource::ServeurAssujetti),
        ];
        for (texte, nature) in cas {
            let s = SourceId::nouveau(texte).unwrap();
            assert_eq!(s.nature(), nature, "{texte}");
            assert_eq!(s.as_str(), texte);
        }
        assert_eq!(
            SourceId::nouveau("F-E01-P03").unwrap().mode(),
            Mode::Formation
        );
        assert_eq!(SourceId::nouveau("P-E01-P03").unwrap().mode(), Mode::Reel);
    }

    #[test]
    fn sources_invalides() {
        for texte in [
            "",
            "P-E01",
            "P-e01-P03",
            "E-E01-P03",
            "SRV-",
            "P-E01-P03-X",
            "WEB-B-X",
            "P-E 1-P03",
        ] {
            assert!(SourceId::nouveau(texte).is_err(), "{texte}");
        }
    }

    #[test]
    fn seq_bornes() {
        assert_eq!(Seq::PREMIER.get(), 1);
        assert_eq!(Seq::PREMIER.succ().unwrap().get(), 2);
        assert!(Seq::depuis_lecture(0).is_err());
        let max = Seq::depuis_lecture(BORNE_COMPTEUR).unwrap();
        assert_eq!(max.succ(), Err(ErreurNumerotation::Depassement));
        assert!(Seq::depuis_lecture(BORNE_COMPTEUR + 1).is_err());
        assert!(NumDoc::depuis_lecture(0).is_err());
    }

    #[test]
    fn types_et_politiques() {
        assert!(TypeEnr::nouveau("TICKET").is_ok());
        assert!(TypeEnr::nouveau("ticket").is_err());
        assert!(TypeEnr::nouveau("1A").is_err());
        assert_eq!(TypeEnr::nouveau("JET").unwrap(), TypeEnr::JET);
        assert!(PolitiqueId::nouveau("POL-FR-2027-1").is_ok());
        assert!(PolitiqueId::nouveau("pol").is_err());
        assert!(Siren::nouveau("123456789").is_ok());
        assert!(Siren::nouveau("12345678").is_err());
    }

    proptest! {
        #[test]
        fn succ_strictement_croissant(v in 1u64..BORNE_COMPTEUR) {
            let s = Seq::depuis_lecture(v).unwrap();
            prop_assert_eq!(s.succ().unwrap().get(), v + 1);
        }
    }
}
