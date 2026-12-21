// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Enregistrement fiscal `EXPORT` (INA § 6.3, § 6.4.11 ; AR § 3, § 11.3 ; F-FIS-13) : trace
//! chaînée et doublement signée de chaque export de contrôle remis, avec son miroir JET `EXPORT`
//! (code normatif du catalogue, `MIROIR_DE`) inscrit dans la **même transaction**, tête de chaîne
//! verrouillée (ADR 0002).
//!
//! Canon `ExportCanonV1` (`t = "EXPORT"`, `v = 1`), objet fermé :
//! - `mode` (`REEL` / `FORMATION`, celui de la source émettrice) ;
//! - `nom` : nom du répertoire d'export ; `finalite` (`CONTROLE`, `RESTITUTION`…, code) ;
//! - `format` : format et version de l'export ([`crate::export::FORMAT_EXPORT`]) ;
//! - `periode` : `{"au": date, "du"?: date}` (`du` absent : depuis l'origine de chaque chaîne) ;
//! - `sources` : périmètre, tête de chaque source **dans l'instantané** `{source_id, seq_fin,
//!   hash_fin}` (`seq_fin = 0` et `hash_fin` = genèse pour une chaîne vide), triées ;
//! - `nb_enregistrements`, `nb_fichiers`, `manifeste_sha512` : SHA-512 du fichier
//!   `manifeste.json` de l'export, qui liste le SHA-512 et la taille de chaque fichier ;
//! - `auteur` ([`AuteurAction`] : compte, rôle, origine back-office ou MCP, second facteur) ;
//! - `instantane` (prise de l'instantané), `horodatage` (inscription), `version_logicielle`.
//!
//! **Règle de l'instantané.** L'export est un instantané cohérent du registre (transaction
//! `REPEATABLE READ`) ; l'enregistrement `EXPORT` qui le décrit est inscrit **après** la prise de
//! l'instantané (son `manifeste_sha512` n'est connu qu'une fois les fichiers écrits) et ne peut donc
//! pas figurer dans l'export qu'il atteste. L'export N est attesté par l'enregistrement `EXPORT`
//! visible dans les exports suivants et dans l'archive. `tilo-verify` accepte les deux cas :
//! l'export N, sans sa propre trace (le manifeste y est vérifié fichier par fichier), et l'export
//! N + 1, où la trace de N est contrôlée (canon, miroir, et périmètre recoupé avec les chaînes
//! exportées : la tête déclarée pour chaque source doit être un préfixe de la chaîne actuelle).
//!
//! Exigences : LEG-ARCH-08, LEG-DATA-04, TECH-ARCH-03, TECH-JET-01, INV-INALT-04, ADR 0001.

use crate::auteur::AuteurAction;
use crate::canon::{self, CANON_V, ValeurCanonique};
use crate::chaine::{EnregistrementScelle, EtatChaine};
use crate::domaine::Mode;
use crate::hachage::Empreinte512;
use crate::jet::{CodeJet, ErreurJet, VersionLogicielle};
use crate::numerotation::{SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::schema::{Champs, ErreurSchema, Objet, code_valide, entier_u64, invalide};
use crate::signature::Signataire;
use crate::temps::{DateMetier, Horodatage};

/// Longueur maximale du nom d'un export (répertoire).
pub const NOM_MAX: usize = 200;

/// Longueur maximale de l'identifiant de format.
pub const FORMAT_MAX: usize = 64;

/// Erreur de construction, de lecture ou de scellement d'un enregistrement `EXPORT`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurExportCanon {
    /// Schéma ou valeur invalide.
    #[error("EXPORT : {0}")]
    Schema(#[from] ErreurSchema),
    /// Version logicielle invalide.
    #[error("EXPORT : {0}")]
    Jet(#[from] ErreurJet),
    /// Règle de forme violée.
    #[error("EXPORT : {0}")]
    Regle(String),
    /// Scellement impossible.
    #[error("EXPORT : scellement : {0}")]
    Scellement(#[from] crate::chaine::ErreurScellement),
}

fn regle(texte: impl Into<String>) -> ErreurExportCanon {
    ErreurExportCanon::Regle(texte.into())
}

/// Tête d'une source dans l'instantané exporté.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerimetreSource {
    /// Source.
    pub source_id: SourceId,
    /// Dernière position exportée (0 : chaîne vide).
    pub seq_fin: u64,
    /// Hash de cette position (genèse pour une chaîne vide).
    pub hash_fin: Empreinte512,
}

/// Canon de l'enregistrement `EXPORT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportCanonV1 {
    /// Mode de la source émettrice.
    pub mode: Mode,
    /// Nom du répertoire d'export.
    pub nom: String,
    /// Finalité (code : `CONTROLE`, `RESTITUTION`, `RESTITUTION_ARCHIVE`…).
    pub finalite: String,
    /// Format et version de l'export.
    pub format: String,
    /// Début de la période couverte (`None` : depuis l'origine de chaque chaîne).
    pub periode_du: Option<DateMetier>,
    /// Fin de la période couverte (date de l'instantané).
    pub periode_au: DateMetier,
    /// Périmètre : têtes des sources dans l'instantané, triées par identifiant.
    pub sources: Vec<PerimetreSource>,
    /// Nombre d'enregistrements exportés.
    pub nb_enregistrements: u64,
    /// Nombre de fichiers listés par le manifeste.
    pub nb_fichiers: u64,
    /// SHA-512 du fichier `manifeste.json` de l'export.
    pub manifeste_sha512: Empreinte512,
    /// Auteur de la demande.
    pub auteur: AuteurAction,
    /// Prise de l'instantané.
    pub instantane: Horodatage,
    /// Inscription de l'enregistrement.
    pub horodatage: Horodatage,
    /// Version logicielle de l'exportateur (CLAUDE.md règle 10).
    pub version_logicielle: VersionLogicielle,
}

fn texte_ascii(t: &str, max: usize) -> bool {
    !t.is_empty() && t.len() <= max && t.bytes().all(|b| b.is_ascii_graphic())
}

impl ExportCanonV1 {
    /// Contrôles de forme.
    pub fn valider(&self) -> Result<(), ErreurExportCanon> {
        if !texte_ascii(&self.nom, NOM_MAX) || self.nom.contains(['/', '\\']) || self.nom == ".." {
            return Err(regle(
                "nom de l'export invalide (ASCII imprimable, sans séparateur)",
            ));
        }
        if !code_valide(&self.finalite) {
            return Err(regle("finalité invalide (code attendu)"));
        }
        if !texte_ascii(&self.format, FORMAT_MAX) {
            return Err(regle("format invalide"));
        }
        if self.periode_du.is_some_and(|du| du > self.periode_au) {
            return Err(regle("période : début postérieur à la fin"));
        }
        if self.sources.is_empty() {
            return Err(regle("périmètre vide"));
        }
        let croissant = self
            .sources
            .windows(2)
            .all(|p| matches!(p, [a, b] if a.source_id.as_str() < b.source_id.as_str()));
        if !croissant {
            return Err(regle("périmètre : sources non triées ou en double"));
        }
        if self.nb_fichiers == 0 {
            return Err(regle("manifeste sans fichier"));
        }
        if self.horodatage < self.instantane {
            return Err(regle("inscription antérieure à l'instantané"));
        }
        self.auteur.valider()?;
        Ok(())
    }

    fn valeur_periode(&self) -> ValeurCanonique {
        Objet::new()
            .ch("au", &self.periode_au.en_texte())
            .opt_ch("du", self.periode_du.map(DateMetier::en_texte).as_deref())
            .fin()
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("t", TypeEnr::EXPORT.as_str())
            .ent("v", i64::from(CANON_V))
            .ch("mode", self.mode.code())
            .ch("nom", &self.nom)
            .ch("finalite", &self.finalite)
            .ch("format", &self.format)
            .val("periode", self.valeur_periode())
            .val(
                "sources",
                ValeurCanonique::Tableau(
                    self.sources
                        .iter()
                        .map(|s| {
                            Objet::new()
                                .ch("source_id", s.source_id.as_str())
                                .val("seq_fin", entier_u64(s.seq_fin))
                                .ch("hash_fin", &s.hash_fin.en_hex())
                                .fin()
                        })
                        .collect(),
                ),
            )
            .val("nb_enregistrements", entier_u64(self.nb_enregistrements))
            .val("nb_fichiers", entier_u64(self.nb_fichiers))
            .ch("manifeste_sha512", &self.manifeste_sha512.en_hex())
            .val("auteur", self.auteur.en_valeur())
            .ch("instantane", &self.instantane.en_rfc3339())
            .ch("horodatage", &self.horodatage.en_rfc3339())
            .ch("version_logicielle", self.version_logicielle.as_str())
            .fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurExportCanon> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon `EXPORT` (strict : champ inconnu refusé). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurExportCanon> {
        let mut c = Champs::depuis(
            canon::decoder(octets).map_err(ErreurSchema::from)?,
            "export",
        )?;
        if c.chaine("t")? != TypeEnr::EXPORT.as_str() {
            return Err(invalide("t", "EXPORT attendu").into());
        }
        if c.entier("v")? != i64::from(CANON_V) {
            return Err(invalide("v", "version de canon non prise en charge").into());
        }
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or_else(|| invalide("mode", mode_texte))?;
        let nom = c.chaine("nom")?;
        let finalite = c.chaine("finalite")?;
        let format = c.chaine("format")?;
        let mut p = c.objet("periode")?;
        let periode_au = p.date("au")?;
        let periode_du = p
            .chaine_opt("du")?
            .map(|t| DateMetier::depuis_texte(&t))
            .transpose()
            .map_err(ErreurSchema::from)?;
        p.terminer()?;
        let sources = c
            .tableau("sources")?
            .into_iter()
            .map(|v| {
                let mut x = Champs::depuis(v, "sources")?;
                let s = PerimetreSource {
                    source_id: x.source("source_id")?,
                    seq_fin: x.naturel("seq_fin")?,
                    hash_fin: x.empreinte("hash_fin")?,
                };
                x.terminer()?;
                Ok(s)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let nb_enregistrements = c.naturel("nb_enregistrements")?;
        let nb_fichiers = c.naturel("nb_fichiers")?;
        let manifeste_sha512 = c.empreinte("manifeste_sha512")?;
        let auteur = AuteurAction::depuis_valeur(&c.obligatoire("auteur")?)?;
        let instantane = c.horodatage("instantane")?;
        let horodatage = c.horodatage("horodatage")?;
        let version_logicielle = VersionLogicielle::nouvelle(&c.chaine("version_logicielle")?)?;
        c.terminer()?;
        Ok(ExportCanonV1 {
            mode,
            nom,
            finalite,
            format,
            periode_du,
            periode_au,
            sources,
            nb_enregistrements,
            nb_fichiers,
            manifeste_sha512,
            auteur,
            instantane,
            horodatage,
            version_logicielle,
        })
    }

    /// Relit un enregistrement scellé de type `EXPORT` (ne valide pas).
    pub fn depuis_enregistrement(e: &EnregistrementScelle) -> Result<Self, ErreurExportCanon> {
        if e.en_tete.type_enr != TypeEnr::EXPORT {
            return Err(regle(format!(
                "type {} au lieu de EXPORT",
                e.en_tete.type_enr.as_str()
            )));
        }
        Self::depuis_canon(&e.canon)
    }

    /// Détails du miroir JET `EXPORT` (schéma du catalogue INA § 6.4.11 : nom, finalité, format,
    /// période, SHA-512 du manifeste, auteur).
    #[must_use]
    pub fn details_miroir(&self) -> Vec<(&'static str, ValeurCanonique)> {
        vec![
            ("nom", ValeurCanonique::chaine(&self.nom)),
            ("finalite", ValeurCanonique::chaine(&self.finalite)),
            ("format", ValeurCanonique::chaine(&self.format)),
            ("periode", self.valeur_periode()),
            (
                "manifeste_sha512",
                ValeurCanonique::chaine(&self.manifeste_sha512.en_hex()),
            ),
            ("auteur", self.auteur.en_valeur()),
        ]
    }

    /// Valide et scelle dans la chaîne de `etat` (source autorisée à émettre `EXPORT` : poste,
    /// serveur d'établissement ou `SRV-A` ; mode identique à celui de la source ; le périmètre
    /// de la source émettrice s'arrête avant l'enregistrement). Ne modifie pas l'état.
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurExportCanon> {
        let source = etat.source_id();
        if !CodeJet::Export.autorise_pour(source.nature()) {
            return Err(regle(format!(
                "la source {source} ne peut pas émettre EXPORT"
            )));
        }
        if source.mode() != self.mode {
            return Err(regle("mode incohérent avec la source émettrice"));
        }
        let prochain = etat
            .prochain_seq()
            .map_err(crate::chaine::ErreurScellement::from)?;
        if self
            .sources
            .iter()
            .any(|s| &s.source_id == source && s.seq_fin >= prochain.get())
        {
            return Err(regle(
                "le périmètre de la source émettrice doit précéder l'enregistrement EXPORT",
            ));
        }
        let canon = self.canoniser()?;
        Ok(etat.sceller(TypeEnr::EXPORT, canon, politique, signataires)?)
    }
}
