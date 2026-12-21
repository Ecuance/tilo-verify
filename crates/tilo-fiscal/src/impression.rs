// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Canon `IMPRESSION` (`ImpressionCanonV1`, MS § 3.4.5 ; INA § 8 ; D-MET-14) : journal des
//! remises de justificatifs (original, duplicata, envoi électronique, échecs).
//!
//! Règles contrôlées par [`ImpressionCanonV1::valider`] (avant scellement, à l'ingestion et par
//! `tilo-verify`) :
//! - **original** = première remise réussie d'un document, **duplicata** = toute remise suivante,
//!   avec rang contigu par (document, source émettrice) et motif obligatoire (LEG-TICKET-04,
//!   TECH-TICKET-01, I-INA-08, D-INA-07) ;
//! - le document remis est cité par une **référence cryptographique** (source, seq, numéro, hash :
//!   I-INA-08) et appartient au même mode que la source émettrice (CLAUDE.md règle 4,
//!   INV-CLO-13) ;
//! - le **gabarit** utilisé est scellé par son identité `{id, version, hash}` (D-MET-14, tranchée
//!   le 2026-12-18) : un duplicata est rendu exclusivement depuis le canon du document, la mise en
//!   page est prouvée par le gabarit cité ;
//! - un échec (`ECHEC_IMPRESSION`, `ECHEC_ENVOI`) porte son erreur ; aucune autre nature n'en porte.
//!
//! Le miroir JET (`DUPLICATA`, `ECHEC_IMPRESSION`) est scellé juste après, dans la même
//! transaction (D-INA-02, INA § 6.3), par l'appelant. `canon_v = 1` **provisoire** (D-CERT-03).

use crate::canon::{self, CANON_V, ValeurCanonique};
use crate::chaine::{EnregistrementScelle, ErreurScellement, EtatChaine};
use crate::domaine::Mode;
use crate::hachage::Empreinte512;
use crate::jet::{RefOperateur, VersionLogicielle};
use crate::numerotation::{NumDoc, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::schema::{Champs, ErreurSchema, Objet, code_valide, entier_u64, invalide, texte_valide};
use crate::signature::Signataire;
use crate::temps::{DateMetier, Horodatage};
use crate::ticket::{
    Etablissement, LONGUEUR_MAX_TEXTE, RefDocument, enumeration, lire_enum, lire_operateur,
    valeur_operateur,
};

enumeration!(
    /// Nature d'une remise de justificatif (MS § 3.4.5).
    NatureImpression {
        /// Première remise réussie du document.
        Original = "ORIGINAL",
        /// Toute remise suivante d'un document déjà remis (rang contigu, motif obligatoire).
        Duplicata = "DUPLICATA",
        /// Envoi électronique (première remise par courriel ou QR).
        EnvoiElectronique = "ENVOI_ELECTRONIQUE",
        /// Échec de l'impression physique.
        EchecImpression = "ECHEC_IMPRESSION",
        /// Échec de l'envoi électronique.
        EchecEnvoi = "ECHEC_ENVOI",
    }
);

impl NatureImpression {
    /// Vrai pour une remise réussie (le document est alors « remis », INA § 8.1).
    #[must_use]
    pub const fn est_remise(self) -> bool {
        matches!(
            self,
            NatureImpression::Original
                | NatureImpression::Duplicata
                | NatureImpression::EnvoiElectronique
        )
    }

    /// Vrai pour un échec.
    #[must_use]
    pub const fn est_echec(self) -> bool {
        matches!(
            self,
            NatureImpression::EchecImpression | NatureImpression::EchecEnvoi
        )
    }
}

enumeration!(
    /// Canal de remise (MS § 3.4.5).
    CanalImpression {
        /// Imprimante (ESC/POS…).
        Imprimante = "IMPRIMANTE",
        /// Courriel.
        Courriel = "COURRIEL",
        /// Affichage d'un QR de justificatif dématérialisé.
        Qr = "QR",
    }
);

/// Identité scellée du gabarit d'impression (D-MET-14 : `gabarit {id, version, hash}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GabaritRef {
    /// Identifiant stable du gabarit.
    pub id: String,
    /// Version (≥ 1) de la table de versions du gabarit.
    pub version: u32,
    /// Empreinte SHA-512 du contenu canonique du gabarit.
    pub hash: Empreinte512,
}

impl GabaritRef {
    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("id", &self.id)
            .ent("version", i64::from(self.version))
            .ch("hash", &self.hash.en_hex())
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let g = GabaritRef {
            id: c.chaine("id")?,
            version: c.naturel("version")?,
            hash: c.empreinte("hash")?,
        };
        c.terminer()?;
        Ok(g)
    }
}

/// Erreurs du canon `IMPRESSION`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurImpression {
    /// Schéma.
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
    /// Règle ou invariant violé.
    #[error("{invariant} : {detail}")]
    Incoherence {
        /// Identifiant d'exigence ou d'invariant.
        invariant: &'static str,
        /// Détail.
        detail: String,
    },
    /// Échec du scellement.
    #[error(transparent)]
    Scellement(#[from] ErreurScellement),
}

fn exiger(
    c: bool,
    invariant: &'static str,
    detail: impl Into<String>,
) -> Result<(), ErreurImpression> {
    if c {
        Ok(())
    } else {
        Err(ErreurImpression::Incoherence {
            invariant,
            detail: detail.into(),
        })
    }
}

fn operateur_valide(o: &RefOperateur) -> bool {
    texte_valide(&o.id, 64) && texte_valide(&o.nom_affiche, LONGUEUR_MAX_TEXTE)
}

/// Identifiant imprimé d'une impression : `<source>-I<num_doc>` (INA § 8.2 règle 2).
#[must_use]
pub fn identifiant_impression(source: &SourceId, num_doc: NumDoc) -> String {
    format!("{source}-I{:08}", num_doc.get())
}

/// Canon `IMPRESSION`, `canon_v = 1` (**provisoire**, D-CERT-03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpressionCanonV1 {
    /// Mode (formation ⇔ source `F-*`).
    pub mode: Mode,
    /// Établissement recopié (autoportance, LNE 3).
    pub etablissement: Etablissement,
    /// Source émettrice de la remise.
    pub poste: SourceId,
    /// Libellé de la source émettrice.
    pub libelle_poste: String,
    /// Opérateur qui a demandé la remise.
    pub operateur: RefOperateur,
    /// Responsable ayant autorisé (duplicata à partir du 2ᵉ, D-INA-06).
    pub responsable: Option<RefOperateur>,
    /// Instant de la remise.
    pub horodatage: Horodatage,
    /// Décalage local en minutes.
    pub tz_min: i16,
    /// Journée commerciale de la remise.
    pub date_metier: DateMetier,
    /// Document remis (référence cryptographique, I-INA-08).
    pub document: RefDocument,
    /// Type d'enregistrement du document remis (`TICKET`, `CLOTURE`…).
    pub type_document: String,
    /// Nature de la remise.
    pub nature: NatureImpression,
    /// Rang du duplicata (contigu par document et source émettrice ; duplicata seulement).
    pub rang_duplicata: Option<u32>,
    /// Canal.
    pub canal: CanalImpression,
    /// Périphérique utilisé (code de configuration), le cas échéant.
    pub peripherique: Option<String>,
    /// Code du motif (obligatoire pour un duplicata).
    pub motif_code: Option<String>,
    /// Texte du motif (obligatoire pour `AUTRE`).
    pub motif: Option<String>,
    /// Erreur d'un échec (obligatoire pour un échec, interdite sinon).
    pub erreur: Option<String>,
    /// Gabarit utilisé (D-MET-14).
    pub gabarit: GabaritRef,
    /// Version logicielle (CLAUDE.md règle 10).
    pub version_logicielle: VersionLogicielle,
}

impl ImpressionCanonV1 {
    /// Contrôles de forme et règles du duplicata.
    pub fn valider(&self) -> Result<(), ErreurImpression> {
        exiger(
            self.mode == self.poste.mode(),
            "INV-CLO-13",
            format!("mode {} sur la source {}", self.mode.code(), self.poste),
        )?;
        exiger(
            self.document.source_id.mode() == self.mode,
            "INV-CLO-13",
            "document d'un autre mode (formation strictement isolée, CLAUDE.md règle 4)",
        )?;
        let e = &self.etablissement;
        exiger(
            e.siret.len() == 14
                && e.siret.bytes().all(|b| b.is_ascii_digit())
                && e.siret.starts_with(e.siren.as_str())
                && texte_valide(&e.nom, LONGUEUR_MAX_TEXTE)
                && texte_valide(&e.adresse, LONGUEUR_MAX_TEXTE),
            "LNE-3",
            "identité de l'établissement",
        )?;
        exiger(
            texte_valide(&self.libelle_poste, LONGUEUR_MAX_TEXTE),
            "LNE-3",
            "libellé du poste",
        )?;
        exiger(
            operateur_valide(&self.operateur),
            "MS-3.4.5",
            "opérateur obligatoire",
        )?;
        exiger(
            self.responsable
                .as_ref()
                .is_none_or(|r| operateur_valide(r) && r.id != self.operateur.id),
            "D-INA-06",
            "responsable distinct de l'opérateur",
        )?;
        exiger(
            (-720..=840).contains(&self.tz_min),
            "MS-4.1",
            "tz_min hors de −720..=840",
        )?;
        exiger(
            code_valide(&self.type_document),
            "MS-3.4.5",
            "type de document",
        )?;
        exiger(
            texte_valide(&self.document.numero, LONGUEUR_MAX_TEXTE),
            "I-INA-08",
            "numéro du document",
        )?;
        let duplicata = self.nature == NatureImpression::Duplicata;
        exiger(
            self.rang_duplicata.is_some() == duplicata,
            "I-INA-08",
            "rang obligatoire pour un duplicata, interdit sinon",
        )?;
        exiger(
            self.rang_duplicata.is_none_or(|r| r >= 1),
            "I-INA-08",
            "rang de duplicata ≥ 1",
        )?;
        exiger(
            !duplicata || self.motif_code.is_some(),
            "LEG-TICKET-04",
            "motif obligatoire pour un duplicata",
        )?;
        exiger(
            self.motif_code.as_deref().is_none_or(code_valide),
            "MS-3.4.5",
            "code de motif",
        )?;
        exiger(
            self.motif_code.as_deref() != Some("AUTRE") || self.motif.is_some(),
            "MS-3.4.5",
            "motif obligatoire pour AUTRE",
        )?;
        exiger(
            self.erreur.is_some() == self.nature.est_echec(),
            "MS-3.4.5",
            "erreur obligatoire pour un échec, interdite sinon",
        )?;
        exiger(
            matches!(
                (self.nature, self.canal),
                (
                    NatureImpression::EchecImpression,
                    CanalImpression::Imprimante
                ) | (NatureImpression::EchecEnvoi, CanalImpression::Courriel)
                    | (
                        NatureImpression::EnvoiElectronique,
                        CanalImpression::Courriel | CanalImpression::Qr
                    )
                    | (NatureImpression::Original | NatureImpression::Duplicata, _)
            ),
            "MS-3.4.5",
            "canal incompatible avec la nature",
        )?;
        let textes = [
            self.peripherique.as_ref(),
            self.motif.as_ref(),
            self.erreur.as_ref(),
        ];
        exiger(
            textes
                .into_iter()
                .flatten()
                .all(|t| texte_valide(t, LONGUEUR_MAX_TEXTE)),
            "MS-4.1",
            "texte trop long ou vide",
        )?;
        exiger(
            texte_valide(&self.gabarit.id, 64) && self.gabarit.version >= 1,
            "D-MET-14",
            "identité du gabarit",
        )
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("t", TypeEnr::IMPRESSION.as_str())
            .ent("v", i64::from(CANON_V))
            .ch("mode", self.mode.code())
            .val("etablissement", self.etablissement.valeur())
            .val(
                "poste",
                Objet::new()
                    .ch("source_id", self.poste.as_str())
                    .ch("libelle", &self.libelle_poste)
                    .fin(),
            )
            .val("operateur", valeur_operateur(&self.operateur))
            .opt_val(
                "responsable",
                self.responsable.as_ref().map(valeur_operateur),
            )
            .ch("horodatage", &self.horodatage.en_rfc3339())
            .ent("tz_min", i64::from(self.tz_min))
            .ch("date_metier", &self.date_metier.en_texte())
            .val("document", self.document.valeur())
            .ch("type_document", &self.type_document)
            .ch("nature", self.nature.code())
            .opt_val(
                "rang_duplicata",
                self.rang_duplicata.map(|r| entier_u64(u64::from(r))),
            )
            .ch("canal", self.canal.code())
            .opt_ch("peripherique", self.peripherique.as_deref())
            .opt_ch("motif_code", self.motif_code.as_deref())
            .opt_ch("motif", self.motif.as_deref())
            .opt_ch("erreur", self.erreur.as_deref())
            .val("gabarit", self.gabarit.valeur())
            .ch("version_logicielle", self.version_logicielle.as_str())
            .fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurImpression> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon (strict, schéma fermé). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "impression")?;
        if c.chaine("t")? != TypeEnr::IMPRESSION.as_str() {
            return Err(invalide("t", "IMPRESSION attendu"));
        }
        if c.entier("v")? != i64::from(CANON_V) {
            return Err(invalide("v", "version de canon non prise en charge"));
        }
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or_else(|| invalide("mode", mode_texte))?;
        let etablissement = Etablissement::lire(c.objet("etablissement")?)?;
        let mut p = c.objet("poste")?;
        let poste = p.source("source_id")?;
        let libelle_poste = p.chaine("libelle")?;
        p.terminer()?;
        let r = ImpressionCanonV1 {
            mode,
            etablissement,
            poste,
            libelle_poste,
            operateur: lire_operateur(c.objet("operateur")?)?,
            responsable: c
                .objet_opt("responsable")?
                .map(lire_operateur)
                .transpose()?,
            horodatage: c.horodatage("horodatage")?,
            tz_min: c
                .entier("tz_min")
                .and_then(|n| i16::try_from(n).map_err(|_| invalide("tz_min", "hors plage")))?,
            date_metier: c.date("date_metier")?,
            document: RefDocument::lire(c.objet("document")?)?,
            type_document: c.chaine("type_document")?,
            nature: lire_enum(&mut c, "nature", NatureImpression::depuis_code)?,
            rang_duplicata: c.naturel_opt("rang_duplicata")?,
            canal: lire_enum(&mut c, "canal", CanalImpression::depuis_code)?,
            peripherique: c.chaine_opt("peripherique")?,
            motif_code: c.chaine_opt("motif_code")?,
            motif: c.chaine_opt("motif")?,
            erreur: c.chaine_opt("erreur")?,
            gabarit: GabaritRef::lire(c.objet("gabarit")?)?,
            version_logicielle: VersionLogicielle::nouvelle(&c.chaine("version_logicielle")?)
                .map_err(|e| invalide("version_logicielle", e.to_string()))?,
        };
        c.terminer()?;
        Ok(r)
    }

    /// Relit un enregistrement scellé (type et source émettrice contrôlés).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurImpression> {
        if enr.en_tete.type_enr != TypeEnr::IMPRESSION {
            return Err(invalide("type_enr", "IMPRESSION attendu").into());
        }
        let canon = Self::depuis_canon(&enr.canon)?;
        exiger(
            canon.poste == enr.en_tete.source_id,
            "MS-3.2",
            "poste ≠ source de la chaîne",
        )?;
        Ok(canon)
    }

    /// Valide et scelle. Ne modifie pas l'état (ADR 0002).
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurImpression> {
        let canon = self.canoniser()?;
        exiger(
            self.poste == *etat.source_id(),
            "MS-3.2",
            "canon présenté à la chaîne d'une autre source",
        )?;
        Ok(etat.sceller(TypeEnr::IMPRESSION, canon, politique, signataires)?)
    }
}
