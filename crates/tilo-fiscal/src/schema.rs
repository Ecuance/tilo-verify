// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Lecture et écriture strictes des objets canoniques métier (schéma fermé, MS § 4.1 règle 1).
//!
//! Les canons `TICKET` et `CLOTURE` sont relus champ par champ : chaque champ lu est retiré, un
//! champ restant est refusé (équivalent de `deny_unknown_fields`). Les entiers sont bornés par le
//! canonicaliseur (|n| ≤ 2^53 − 1) ; les additions de montants passent par [`somme`], qui refuse
//! tout dépassement de cette borne (jamais d'arrondi ni de troncature).

use std::collections::BTreeMap;

use crate::canon::{ENTIER_MAX, ErreurCanon, ValeurCanonique};
use crate::hachage::Empreinte512;
use crate::numerotation::{ErreurNumerotation, Seq, SourceId};
use crate::temps::{DateMetier, ErreurTemps, Horodatage};

/// Erreur de schéma d'un canon métier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurSchema {
    /// Canon invalide.
    #[error("canon : {0}")]
    Canon(#[from] ErreurCanon),
    /// Champ obligatoire absent.
    #[error("champ obligatoire absent : {0}")]
    ChampManquant(String),
    /// Champ inconnu (schéma fermé).
    #[error("champ inconnu : {0}")]
    ChampInconnu(String),
    /// Valeur de mauvais type ou hors domaine.
    #[error("valeur invalide pour le champ {champ} : {raison}")]
    ValeurInvalide {
        /// Champ.
        champ: String,
        /// Raison.
        raison: String,
    },
    /// Identifiant ou compteur invalide.
    #[error(transparent)]
    Numerotation(#[from] ErreurNumerotation),
    /// Date ou horodatage invalide.
    #[error(transparent)]
    Temps(#[from] ErreurTemps),
    /// Dépassement de la borne canonique lors d'une somme.
    #[error("dépassement de la borne canonique ±(2^53 − 1)")]
    Depassement,
}

pub(crate) fn invalide(champ: &str, raison: impl Into<String>) -> ErreurSchema {
    ErreurSchema::ValeurInvalide {
        champ: champ.to_owned(),
        raison: raison.into(),
    }
}

/// Somme contrôlée, bornée à ±(2^53 − 1) (CL § 2 : un dépassement est une erreur typée).
pub fn somme(a: i64, b: i64) -> Result<i64, ErreurSchema> {
    a.checked_add(b)
        .filter(|v| (-ENTIER_MAX..=ENTIER_MAX).contains(v))
        .ok_or(ErreurSchema::Depassement)
}

/// Différence contrôlée, bornée à ±(2^53 − 1).
pub fn difference(a: i64, b: i64) -> Result<i64, ErreurSchema> {
    a.checked_sub(b)
        .filter(|v| (-ENTIER_MAX..=ENTIER_MAX).contains(v))
        .ok_or(ErreurSchema::Depassement)
}

/// Valeur absolue (toujours représentable pour un entier canonique).
pub(crate) fn absolu(a: i64) -> Result<i64, ErreurSchema> {
    a.checked_abs().ok_or(ErreurSchema::Depassement)
}

/// Code d'énumération recopié : 1 à 32 caractères `[A-Z0-9_]` (MS § 4.1 règle 8).
pub(crate) fn code_valide(texte: &str) -> bool {
    (1..=32).contains(&texte.len())
        && texte
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Texte libre recopié : 1 à `max` caractères (la forme NFC est contrôlée par le canonicaliseur).
pub(crate) fn texte_valide(texte: &str, max: usize) -> bool {
    !texte.is_empty() && texte.chars().count() <= max
}

// ---------------------------------------------------------------- écriture

/// Constructeur d'objet canonique.
#[derive(Default)]
pub(crate) struct Objet(BTreeMap<String, ValeurCanonique>);

impl Objet {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn val(&mut self, cle: &str, v: ValeurCanonique) -> &mut Self {
        self.0.insert(cle.to_owned(), v);
        self
    }

    pub(crate) fn ch(&mut self, cle: &str, texte: &str) -> &mut Self {
        self.val(cle, ValeurCanonique::chaine(texte))
    }

    pub(crate) fn ent(&mut self, cle: &str, n: i64) -> &mut Self {
        self.val(cle, ValeurCanonique::Entier(n))
    }

    pub(crate) fn bool(&mut self, cle: &str, b: bool) -> &mut Self {
        self.val(cle, ValeurCanonique::Booleen(b))
    }

    pub(crate) fn opt_ch(&mut self, cle: &str, texte: Option<&str>) -> &mut Self {
        if let Some(t) = texte {
            self.ch(cle, t);
        }
        self
    }

    pub(crate) fn opt_ent(&mut self, cle: &str, n: Option<i64>) -> &mut Self {
        if let Some(n) = n {
            self.ent(cle, n);
        }
        self
    }

    pub(crate) fn opt_val(&mut self, cle: &str, v: Option<ValeurCanonique>) -> &mut Self {
        if let Some(v) = v {
            self.val(cle, v);
        }
        self
    }

    pub(crate) fn fin(&mut self) -> ValeurCanonique {
        ValeurCanonique::Objet(std::mem::take(&mut self.0))
    }
}

/// Entier canonique depuis un `u64` (compteurs bornés à 2^53 − 1 par construction).
pub(crate) fn entier_u64(v: u64) -> ValeurCanonique {
    ValeurCanonique::Entier(i64::try_from(v).unwrap_or(i64::MAX))
}

// ---------------------------------------------------------------- lecture

/// Extracteur de champs : chaque champ lu est retiré ; [`Champs::terminer`] refuse le reste.
pub(crate) struct Champs {
    contexte: &'static str,
    champs: BTreeMap<String, ValeurCanonique>,
}

impl Champs {
    pub(crate) fn depuis(v: ValeurCanonique, contexte: &'static str) -> Result<Self, ErreurSchema> {
        match v {
            ValeurCanonique::Objet(champs) => Ok(Champs { contexte, champs }),
            _ => Err(invalide(contexte, "objet attendu")),
        }
    }

    fn nom(&self, cle: &str) -> String {
        format!("{}.{cle}", self.contexte)
    }

    pub(crate) fn obligatoire(&mut self, cle: &str) -> Result<ValeurCanonique, ErreurSchema> {
        let nom = self.nom(cle);
        self.champs
            .remove(cle)
            .ok_or(ErreurSchema::ChampManquant(nom))
    }

    pub(crate) fn facultatif(&mut self, cle: &str) -> Option<ValeurCanonique> {
        self.champs.remove(cle)
    }

    pub(crate) fn chaine(&mut self, cle: &str) -> Result<String, ErreurSchema> {
        match self.obligatoire(cle)? {
            ValeurCanonique::Chaine(s) => Ok(s),
            _ => Err(invalide(&self.nom(cle), "chaîne attendue")),
        }
    }

    pub(crate) fn chaine_opt(&mut self, cle: &str) -> Result<Option<String>, ErreurSchema> {
        match self.facultatif(cle) {
            None => Ok(None),
            Some(ValeurCanonique::Chaine(s)) => Ok(Some(s)),
            Some(_) => Err(invalide(&self.nom(cle), "chaîne attendue")),
        }
    }

    pub(crate) fn code(&mut self, cle: &str) -> Result<String, ErreurSchema> {
        let c = self.chaine(cle)?;
        if code_valide(&c) {
            Ok(c)
        } else {
            Err(invalide(&self.nom(cle), format!("code {c:?} invalide")))
        }
    }

    pub(crate) fn code_opt(&mut self, cle: &str) -> Result<Option<String>, ErreurSchema> {
        match self.chaine_opt(cle)? {
            Some(c) if !code_valide(&c) => {
                Err(invalide(&self.nom(cle), format!("code {c:?} invalide")))
            }
            autre => Ok(autre),
        }
    }

    pub(crate) fn entier(&mut self, cle: &str) -> Result<i64, ErreurSchema> {
        match self.obligatoire(cle)? {
            ValeurCanonique::Entier(n) => Ok(n),
            _ => Err(invalide(&self.nom(cle), "entier attendu")),
        }
    }

    pub(crate) fn entier_opt(&mut self, cle: &str) -> Result<Option<i64>, ErreurSchema> {
        match self.facultatif(cle) {
            None => Ok(None),
            Some(ValeurCanonique::Entier(n)) => Ok(Some(n)),
            Some(_) => Err(invalide(&self.nom(cle), "entier attendu")),
        }
    }

    pub(crate) fn naturel<T: TryFrom<i64>>(&mut self, cle: &str) -> Result<T, ErreurSchema> {
        let n = self.entier(cle)?;
        if n < 0 {
            return Err(invalide(&self.nom(cle), "entier positif attendu"));
        }
        T::try_from(n).map_err(|_| invalide(&self.nom(cle), "hors plage"))
    }

    pub(crate) fn naturel_opt<T: TryFrom<i64>>(
        &mut self,
        cle: &str,
    ) -> Result<Option<T>, ErreurSchema> {
        match self.entier_opt(cle)? {
            None => Ok(None),
            Some(n) if n >= 0 => T::try_from(n)
                .map(Some)
                .map_err(|_| invalide(&self.nom(cle), "hors plage")),
            Some(_) => Err(invalide(&self.nom(cle), "entier positif attendu")),
        }
    }

    pub(crate) fn booleen(&mut self, cle: &str) -> Result<bool, ErreurSchema> {
        match self.obligatoire(cle)? {
            ValeurCanonique::Booleen(b) => Ok(b),
            _ => Err(invalide(&self.nom(cle), "booléen attendu")),
        }
    }

    pub(crate) fn objet(&mut self, cle: &'static str) -> Result<Champs, ErreurSchema> {
        Champs::depuis(self.obligatoire(cle)?, cle)
    }

    pub(crate) fn objet_opt(&mut self, cle: &'static str) -> Result<Option<Champs>, ErreurSchema> {
        self.facultatif(cle)
            .map(|v| Champs::depuis(v, cle))
            .transpose()
    }

    pub(crate) fn tableau(&mut self, cle: &str) -> Result<Vec<ValeurCanonique>, ErreurSchema> {
        match self.obligatoire(cle)? {
            ValeurCanonique::Tableau(t) => Ok(t),
            _ => Err(invalide(&self.nom(cle), "tableau attendu")),
        }
    }

    pub(crate) fn tableau_opt(
        &mut self,
        cle: &str,
    ) -> Result<Option<Vec<ValeurCanonique>>, ErreurSchema> {
        match self.facultatif(cle) {
            None => Ok(None),
            Some(ValeurCanonique::Tableau(t)) => Ok(Some(t)),
            Some(_) => Err(invalide(&self.nom(cle), "tableau attendu")),
        }
    }

    pub(crate) fn source(&mut self, cle: &str) -> Result<SourceId, ErreurSchema> {
        Ok(SourceId::nouveau(&self.chaine(cle)?)?)
    }

    pub(crate) fn seq(&mut self, cle: &str) -> Result<Seq, ErreurSchema> {
        Ok(Seq::depuis_lecture(self.naturel::<u64>(cle)?)?)
    }

    pub(crate) fn empreinte(&mut self, cle: &str) -> Result<Empreinte512, ErreurSchema> {
        let texte = self.chaine(cle)?;
        Empreinte512::depuis_hex(&texte).map_err(|e| invalide(&self.nom(cle), e.to_string()))
    }

    pub(crate) fn empreinte_opt(
        &mut self,
        cle: &str,
    ) -> Result<Option<Empreinte512>, ErreurSchema> {
        match self.chaine_opt(cle)? {
            None => Ok(None),
            Some(t) => Empreinte512::depuis_hex(&t)
                .map(Some)
                .map_err(|e| invalide(&self.nom(cle), e.to_string())),
        }
    }

    pub(crate) fn date(&mut self, cle: &str) -> Result<DateMetier, ErreurSchema> {
        Ok(DateMetier::depuis_texte(&self.chaine(cle)?)?)
    }

    pub(crate) fn horodatage(&mut self, cle: &str) -> Result<Horodatage, ErreurSchema> {
        Ok(Horodatage::depuis_rfc3339(&self.chaine(cle)?)?)
    }

    pub(crate) fn terminer(self) -> Result<(), ErreurSchema> {
        match self.champs.into_keys().next() {
            Some(cle) => Err(ErreurSchema::ChampInconnu(format!(
                "{}.{cle}",
                self.contexte
            ))),
            None => Ok(()),
        }
    }
}
