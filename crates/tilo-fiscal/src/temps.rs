// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Horodatages et dates métier, **passés en paramètre** (aucune lecture d'horloge ici).
//!
//! Format canonique (MS § 4.1 règle 6) : RFC 3339 UTC à la milliseconde
//! `YYYY-MM-DDTHH:MM:SS.mmmZ` ; date métier `YYYY-MM-DD`. Plage admise : 1970-01-01 à 9999-12-31.

/// Dernière milliseconde admise (9999-12-31T23:59:59.999Z).
pub const HORODATAGE_MAX_MS: i64 = 253_402_300_799_999;

const MS_PAR_JOUR: i64 = 86_400_000;

/// Erreurs de temps.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurTemps {
    /// Horodatage hors plage.
    #[error("horodatage hors plage : {ms} ms depuis l'époque Unix")]
    HorsPlage {
        /// Valeur reçue.
        ms: i64,
    },
    /// Texte non conforme au format canonique.
    #[error("format de date ou d'horodatage non canonique : {texte:?}")]
    Format {
        /// Texte reçu.
        texte: String,
    },
    /// Date inexistante.
    #[error("date inexistante : {annee:04}-{mois:02}-{jour:02}")]
    DateInexistante {
        /// Année.
        annee: u16,
        /// Mois.
        mois: u8,
        /// Jour.
        jour: u8,
    },
}

/// Nombre de jours depuis 1970-01-01 d'une date civile grégorienne (algorithme de H. Hinnant).
fn jours_depuis_civil(annee: i64, mois: i64, jour: i64) -> i64 {
    let a = if mois <= 2 { annee - 1 } else { annee };
    let ere = a.div_euclid(400);
    let annee_ere = a - ere * 400;
    let m = if mois > 2 { mois - 3 } else { mois + 9 };
    let jour_annee = (153 * m + 2) / 5 + jour - 1;
    let jour_ere = annee_ere * 365 + annee_ere / 4 - annee_ere / 100 + jour_annee;
    ere * 146_097 + jour_ere - 719_468
}

/// Date civile grégorienne d'un nombre de jours depuis 1970-01-01 (algorithme de H. Hinnant).
fn civil_depuis_jours(jours: i64) -> (i64, i64, i64) {
    let z = jours + 719_468;
    let ere = z.div_euclid(146_097);
    let jour_ere = z - ere * 146_097;
    let annee_ere = (jour_ere - jour_ere / 1460 + jour_ere / 36_524 - jour_ere / 146_096) / 365;
    let jour_annee = jour_ere - (365 * annee_ere + annee_ere / 4 - annee_ere / 100);
    let mp = (5 * jour_annee + 2) / 153;
    let jour = jour_annee - (153 * mp + 2) / 5 + 1;
    let mois = if mp < 10 { mp + 3 } else { mp - 9 };
    let annee = annee_ere + ere * 400 + i64::from(mois <= 2);
    (annee, mois, jour)
}

fn bissextile(annee: u16) -> bool {
    (annee.is_multiple_of(4) && !annee.is_multiple_of(100)) || annee.is_multiple_of(400)
}

fn jours_dans_mois(annee: u16, mois: u8) -> u8 {
    match mois {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if bissextile(annee) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Lit `fin - debut` chiffres ASCII à partir de `debut`.
fn lire_chiffres(octets: &[u8], debut: usize, fin: usize) -> Option<i64> {
    let tranche = octets.get(debut..fin)?;
    let mut valeur: i64 = 0;
    for c in tranche {
        if !c.is_ascii_digit() {
            return None;
        }
        valeur = valeur.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
    }
    Some(valeur)
}

/// Instant UTC à la milliseconde, fourni par l'appelant (horloge du poste ou du serveur).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Horodatage(i64);

impl Horodatage {
    /// Construit un horodatage depuis des millisecondes Unix.
    pub fn depuis_ms_unix(ms: i64) -> Result<Self, ErreurTemps> {
        if (0..=HORODATAGE_MAX_MS).contains(&ms) {
            Ok(Horodatage(ms))
        } else {
            Err(ErreurTemps::HorsPlage { ms })
        }
    }

    /// Millisecondes Unix.
    #[must_use]
    pub const fn ms_unix(self) -> i64 {
        self.0
    }

    /// Forme canonique `YYYY-MM-DDTHH:MM:SS.mmmZ`.
    #[must_use]
    pub fn en_rfc3339(self) -> String {
        let jours = self.0.div_euclid(MS_PAR_JOUR);
        let reste = self.0.rem_euclid(MS_PAR_JOUR);
        let (annee, mois, jour) = civil_depuis_jours(jours);
        let heures = reste / 3_600_000;
        let minutes = (reste / 60_000) % 60;
        let secondes = (reste / 1000) % 60;
        let millis = reste % 1000;
        format!(
            "{annee:04}-{mois:02}-{jour:02}T{heures:02}:{minutes:02}:{secondes:02}.{millis:03}Z"
        )
    }

    /// Lit la forme canonique (stricte : 24 caractères, UTC `Z`, millisecondes obligatoires).
    pub fn depuis_rfc3339(texte: &str) -> Result<Self, ErreurTemps> {
        let erreur = || ErreurTemps::Format {
            texte: texte.to_owned(),
        };
        let o = texte.as_bytes();
        let separateurs = [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'.'),
            (23, b'Z'),
        ];
        if o.len() != 24 || separateurs.iter().any(|(i, c)| o.get(*i) != Some(c)) {
            return Err(erreur());
        }
        let champ = |d, f| lire_chiffres(o, d, f).ok_or_else(erreur);
        let annee = champ(0, 4)?;
        let mois = champ(5, 7)?;
        let jour = champ(8, 10)?;
        let heures = champ(11, 13)?;
        let minutes = champ(14, 16)?;
        let secondes = champ(17, 19)?;
        let millis = champ(20, 23)?;
        DateMetier::nouvelle(
            u16::try_from(annee).map_err(|_| erreur())?,
            u8::try_from(mois).map_err(|_| erreur())?,
            u8::try_from(jour).map_err(|_| erreur())?,
        )
        .map_err(|_| erreur())?;
        if heures > 23 || minutes > 59 || secondes > 59 {
            return Err(erreur());
        }
        let jours = jours_depuis_civil(annee, mois, jour);
        let ms =
            jours * MS_PAR_JOUR + heures * 3_600_000 + minutes * 60_000 + secondes * 1000 + millis;
        Self::depuis_ms_unix(ms)
    }
}

/// Date de la journée commerciale (`date_metier`), calculée par l'appelant (coupure paramétrable).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateMetier {
    annee: u16,
    mois: u8,
    jour: u8,
}

impl DateMetier {
    /// Valide et construit une date (1970 à 9999).
    pub fn nouvelle(annee: u16, mois: u8, jour: u8) -> Result<Self, ErreurTemps> {
        if !(1970..=9999).contains(&annee) || jour == 0 || jour > jours_dans_mois(annee, mois) {
            return Err(ErreurTemps::DateInexistante { annee, mois, jour });
        }
        Ok(DateMetier { annee, mois, jour })
    }

    /// Année.
    #[must_use]
    pub const fn annee(self) -> u16 {
        self.annee
    }

    /// Mois (1 à 12).
    #[must_use]
    pub const fn mois(self) -> u8 {
        self.mois
    }

    /// Jour du mois.
    #[must_use]
    pub const fn jour(self) -> u8 {
        self.jour
    }

    /// Premier jour du mois de cette date.
    #[must_use]
    pub const fn premier_du_mois(self) -> Self {
        DateMetier {
            annee: self.annee,
            mois: self.mois,
            jour: 1,
        }
    }

    /// Dernier jour du mois de cette date.
    #[must_use]
    pub fn dernier_du_mois(self) -> Self {
        DateMetier {
            annee: self.annee,
            mois: self.mois,
            jour: jours_dans_mois(self.annee, self.mois),
        }
    }

    /// Même mois civil que `autre`.
    #[must_use]
    pub const fn meme_mois(self, autre: Self) -> bool {
        self.annee == autre.annee && self.mois == autre.mois
    }

    /// Lendemain (erreur au-delà du 9999-12-31).
    pub fn lendemain(self) -> Result<Self, ErreurTemps> {
        let jours = jours_depuis_civil(
            i64::from(self.annee),
            i64::from(self.mois),
            i64::from(self.jour),
        );
        let (a, m, j) = civil_depuis_jours(jours.saturating_add(1));
        let hors = || ErreurTemps::DateInexistante {
            annee: self.annee,
            mois: self.mois,
            jour: self.jour,
        };
        Self::nouvelle(
            u16::try_from(a).map_err(|_| hors())?,
            u8::try_from(m).map_err(|_| hors())?,
            u8::try_from(j).map_err(|_| hors())?,
        )
    }

    /// Premier jour du mois suivant.
    pub fn mois_suivant(self) -> Result<Self, ErreurTemps> {
        self.dernier_du_mois().lendemain()
    }

    /// Forme canonique `YYYY-MM-DD`.
    #[must_use]
    pub fn en_texte(self) -> String {
        format!("{:04}-{:02}-{:02}", self.annee, self.mois, self.jour)
    }

    /// Lit la forme canonique `YYYY-MM-DD`.
    pub fn depuis_texte(texte: &str) -> Result<Self, ErreurTemps> {
        let erreur = || ErreurTemps::Format {
            texte: texte.to_owned(),
        };
        let o = texte.as_bytes();
        if o.len() != 10 || o.get(4) != Some(&b'-') || o.get(7) != Some(&b'-') {
            return Err(erreur());
        }
        let annee = lire_chiffres(o, 0, 4).and_then(|v| u16::try_from(v).ok());
        let mois = lire_chiffres(o, 5, 7).and_then(|v| u8::try_from(v).ok());
        let jour = lire_chiffres(o, 8, 10).and_then(|v| u8::try_from(v).ok());
        match (annee, mois, jour) {
            (Some(a), Some(m), Some(j)) => Self::nouvelle(a, m, j),
            _ => Err(erreur()),
        }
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
    fn valeurs_connues() {
        assert_eq!(
            Horodatage::depuis_ms_unix(0).unwrap().en_rfc3339(),
            "1970-01-01T00:00:00.000Z"
        );
        // 2027-01-15T10:42:07.123Z (exemple de MS § 4.1).
        let h = Horodatage::depuis_rfc3339("2027-01-15T10:42:07.123Z").unwrap();
        assert_eq!(h.ms_unix(), 1_800_009_727_123);
        assert_eq!(h.en_rfc3339(), "2027-01-15T10:42:07.123Z");
        assert_eq!(
            Horodatage::depuis_ms_unix(HORODATAGE_MAX_MS)
                .unwrap()
                .en_rfc3339(),
            "9999-12-31T23:59:59.999Z"
        );
        assert!(Horodatage::depuis_ms_unix(-1).is_err());
    }

    #[test]
    fn formats_refuses() {
        for t in [
            "2027-01-15T10:42:07Z",
            "2027-01-15 10:42:07.123Z",
            "2027-02-30T10:42:07.123Z",
            "2027-01-15T24:00:00.000Z",
            "2027-01-15T10:42:07.123+01:00",
        ] {
            assert!(Horodatage::depuis_rfc3339(t).is_err(), "{t}");
        }
        assert!(DateMetier::depuis_texte("2028-02-29").is_ok());
        assert!(DateMetier::depuis_texte("2027-02-29").is_err());
        assert!(DateMetier::depuis_texte("2027-1-15").is_err());
    }

    proptest! {
        #[test]
        fn aller_retour_horodatage(ms in 0i64..=HORODATAGE_MAX_MS) {
            let h = Horodatage::depuis_ms_unix(ms).unwrap();
            prop_assert_eq!(Horodatage::depuis_rfc3339(&h.en_rfc3339()).unwrap(), h);
        }

        #[test]
        fn aller_retour_date(jours in 0i64..2_932_896) {
            let (a, m, j) = civil_depuis_jours(jours);
            prop_assert_eq!(jours_depuis_civil(a, m, j), jours);
            let d = DateMetier::nouvelle(a as u16, m as u8, j as u8).unwrap();
            prop_assert_eq!(DateMetier::depuis_texte(&d.en_texte()).unwrap(), d);
        }
    }
}
