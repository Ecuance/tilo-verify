// SPDX-License-Identifier: Apache-2.0 OR MIT
//! JET — journal des événements techniques (CLAUDE.md règle 3 ; INA § 6 ; MS § 3.4.6).
//!
//! Un événement JET est un enregistrement de type `JET` de la chaîne de sa source : même
//! chaînage, même double signature (INA § 6.6). Le JET n'est **pas** la journalisation technique
//! `tracing` (non chaînée, sans valeur probante). Canon `JetCanonV1` (INA § 6.2) :
//! `t`, `v`, `code`, `code_v`, `gravite`, `horodatage`, `tz_min`, `date_metier`,
//! `source {source_id, libelle}`, `operateur?`, `responsable?`, `session?`, `refs`, `details`,
//! `version_logicielle` (semver + hash de build, CLAUDE.md règle 10), `mode`.
//! Exigences : TECH-JET-*, LEG-INALT-*, INV-INALT-04, INV-INALT-08, INV-INALT-09, INV-INALT-14.

mod catalogue;

pub use catalogue::{CODE_V, CodeJet, Gravite};

use std::collections::BTreeMap;

use crate::canon::{self, CANON_V, ErreurCanon, ValeurCanonique};
use crate::chaine::{
    Anomalie, EnregistrementScelle, ErreurScellement, EtatChaine, NatureAnomalie, RefEnregistrement,
};
use crate::domaine::Mode;
use crate::hachage::Empreinte512;
use crate::numerotation::{ErreurNumerotation, Seq, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::signature::Signataire;
use crate::temps::{DateMetier, ErreurTemps, Horodatage};

/// Longueur maximale d'un libellé (MS § 4.1 règle 4).
pub const LONGUEUR_MAX_LIBELLE: usize = 200;

/// Erreurs de construction, d'encodage ou de validation d'un événement JET.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurJet {
    /// Canon invalide.
    #[error("canon : {0}")]
    Canon(#[from] ErreurCanon),
    /// Champ obligatoire absent.
    #[error("champ obligatoire absent : {0}")]
    ChampManquant(&'static str),
    /// Champ inconnu (schéma fermé).
    #[error("champ inconnu : {0}")]
    ChampInconnu(String),
    /// Champ de mauvais type ou de valeur invalide.
    #[error("valeur invalide pour le champ {champ} : {raison}")]
    ValeurInvalide {
        /// Champ.
        champ: &'static str,
        /// Raison.
        raison: String,
    },
    /// Code absent du catalogue.
    #[error("code JET inconnu : {0}")]
    CodeInconnu(String),
    /// Version de catalogue non prise en charge.
    #[error("version de catalogue code_v = {0} non prise en charge")]
    CodeVNonPrise(i64),
    /// Gravité non conforme au catalogue.
    #[error("gravité {gravite} non admise pour {code}")]
    GraviteNonAdmise {
        /// Code.
        code: &'static str,
        /// Gravité.
        gravite: &'static str,
    },
    /// Code interdit pour cette nature de source.
    #[error("le code {code} ne peut pas être émis par la source {source_id}")]
    ChaineNonAutorisee {
        /// Code.
        code: &'static str,
        /// Source.
        source_id: String,
    },
    /// Mode incohérent avec la source (formation ⇔ `F-*`).
    #[error("mode {mode} incohérent avec la source {source_id}")]
    ModeIncoherent {
        /// Mode déclaré.
        mode: &'static str,
        /// Source.
        source_id: String,
    },
    /// Détail obligatoire absent.
    #[error("détail obligatoire absent pour {code} : {champ}")]
    DetailManquant {
        /// Code.
        code: &'static str,
        /// Champ.
        champ: &'static str,
    },
    /// Détail hors schéma.
    #[error("détail hors schéma pour {code} : {champ}")]
    DetailInconnu {
        /// Code.
        code: &'static str,
        /// Champ.
        champ: String,
    },
    /// Miroir sans référence `MIROIR_DE` (INV-INALT-04).
    #[error("le miroir {0} doit citer l'enregistrement reflété (refs[role = MIROIR_DE])")]
    MiroirSansReference(&'static str),
    /// Responsable exigé.
    #[error("le code {0} exige un responsable")]
    ResponsableRequis(&'static str),
    /// Source de l'événement différente de celle de la chaîne.
    #[error("source de l'événement {evenement} différente de celle de la chaîne {chaine}")]
    SourceIncoherente {
        /// Source de l'événement.
        evenement: String,
        /// Source de la chaîne.
        chaine: String,
    },
    /// Temps invalide.
    #[error(transparent)]
    Temps(#[from] ErreurTemps),
    /// Numérotation ou identifiant invalide.
    #[error(transparent)]
    Numerotation(#[from] ErreurNumerotation),
    /// Version logicielle invalide.
    #[error("version logicielle invalide : {0:?} (semver+hash SHA-512 hexadécimal attendu)")]
    VersionInvalide(String),
    /// Échec du scellement.
    #[error(transparent)]
    Scellement(#[from] ErreurScellement),
}

/// Version logicielle : semver + hash de build (CLAUDE.md règle 10), forme `M.m.p[-pre]+<hash>`.
///
/// Hypothèse : le hash de build est le SHA-512 du binaire, 128 caractères hexadécimaux minuscules
/// (SHA-1/SHA-256 interdits pour l'intégrité, ADR 0001).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionLogicielle(String);

impl VersionLogicielle {
    /// Valide et construit une version.
    pub fn nouvelle(texte: &str) -> Result<Self, ErreurJet> {
        let invalide = || ErreurJet::VersionInvalide(texte.to_owned());
        let (semver, build) = texte.split_once('+').ok_or_else(invalide)?;
        if build.len() != 128
            || !build
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalide());
        }
        let (noyau, pre) = match semver.split_once('-') {
            Some((n, p)) => (n, Some(p)),
            None => (semver, None),
        };
        let numero_valide = |n: &str| {
            !n.is_empty()
                && n.len() <= 9
                && n.bytes().all(|b| b.is_ascii_digit())
                && (n == "0" || !n.starts_with('0'))
        };
        let parties: Vec<&str> = noyau.split('.').collect();
        if parties.len() != 3 || !parties.iter().all(|p| numero_valide(p)) {
            return Err(invalide());
        }
        if let Some(p) = pre {
            let valide = !p.is_empty()
                && p.split('.').all(|id| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if !valide {
                return Err(invalide());
            }
        }
        Ok(VersionLogicielle(texte.to_owned()))
    }

    /// Texte complet.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Partie semver (sans le hash de build).
    #[must_use]
    pub fn semver(&self) -> &str {
        self.0.split_once('+').map_or(self.0.as_str(), |(s, _)| s)
    }
}

/// Opérateur ou responsable cité (décision D-STO-09 a : nom d'affichage court + identifiant technique).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefOperateur {
    /// Identifiant (pseudonyme).
    pub id: String,
    /// Nom affiché.
    pub nom_affiche: String,
}

/// Session de caisse en cours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefSession {
    /// Source.
    pub source_id: SourceId,
    /// Position de l'enregistrement `SESSION_OUVERTURE`.
    pub seq: Seq,
}

/// Rôle d'une référence (liste fermée ; hypothèse : les cinq rôles cités par INA § 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoleRef {
    /// Enregistrement reflété par un miroir.
    MiroirDe,
    /// Enregistrement d'origine.
    Origine,
    /// Enregistrement correctif.
    Correction,
    /// Document concerné.
    Document,
    /// Cause.
    Cause,
}

impl RoleRef {
    /// Code canonique.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            RoleRef::MiroirDe => "MIROIR_DE",
            RoleRef::Origine => "ORIGINE",
            RoleRef::Correction => "CORRECTION",
            RoleRef::Document => "DOCUMENT",
            RoleRef::Cause => "CAUSE",
        }
    }

    /// Lit un code canonique.
    #[must_use]
    pub fn depuis_code(code: &str) -> Option<Self> {
        [
            RoleRef::MiroirDe,
            RoleRef::Origine,
            RoleRef::Correction,
            RoleRef::Document,
            RoleRef::Cause,
        ]
        .into_iter()
        .find(|r| r.code() == code)
    }
}

/// Référence cryptographique avec son rôle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefJet {
    /// Enregistrement cité (source, seq, hash).
    pub reference: RefEnregistrement,
    /// Rôle.
    pub role: RoleRef,
}

/// Événement du JET, avant scellement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvenementJet {
    /// Code du catalogue.
    pub code: CodeJet,
    /// Gravité.
    pub gravite: Gravite,
    /// Horodatage fourni par l'appelant.
    pub horodatage: Horodatage,
    /// Décalage local en minutes (−720 à +840).
    pub tz_min: i16,
    /// Journée commerciale.
    pub date_metier: DateMetier,
    /// Source émettrice.
    pub source_id: SourceId,
    /// Libellé de la source.
    pub libelle_source: String,
    /// Opérateur (omis pour un événement système).
    pub operateur: Option<RefOperateur>,
    /// Responsable (si l'action a exigé une autorisation).
    pub responsable: Option<RefOperateur>,
    /// Session de caisse en cours.
    pub session: Option<RefSession>,
    /// Enregistrements liés.
    pub refs: Vec<RefJet>,
    /// Détails propres au code.
    pub details: BTreeMap<String, ValeurCanonique>,
    /// Version logicielle.
    pub version_logicielle: VersionLogicielle,
    /// Mode (`FORMATION` seulement pour une source `F-*`).
    pub mode: Mode,
}

impl EvenementJet {
    /// Événement minimal : gravité par défaut du catalogue, mode déduit de la source, sans
    /// opérateur, référence ni détail.
    #[must_use]
    pub fn nouveau(
        code: CodeJet,
        horodatage: Horodatage,
        date_metier: DateMetier,
        source_id: SourceId,
        libelle_source: &str,
        version_logicielle: VersionLogicielle,
    ) -> Self {
        let mode = source_id.mode();
        EvenementJet {
            code,
            gravite: code.gravite_par_defaut(),
            horodatage,
            tz_min: 0,
            date_metier,
            source_id,
            libelle_source: canon::normaliser_texte(libelle_source),
            operateur: None,
            responsable: None,
            session: None,
            refs: Vec::new(),
            details: BTreeMap::new(),
            version_logicielle,
            mode,
        }
    }

    /// Ajoute un détail (texte normalisé NFC par [`ValeurCanonique::chaine`] côté appelant).
    #[must_use]
    pub fn avec_detail(mut self, cle: &str, valeur: ValeurCanonique) -> Self {
        self.details.insert(cle.to_owned(), valeur);
        self
    }

    /// Ajoute une référence.
    #[must_use]
    pub fn avec_ref(mut self, reference: RefEnregistrement, role: RoleRef) -> Self {
        self.refs.push(RefJet { reference, role });
        self
    }

    /// Valide l'événement contre le catalogue (INV-INALT-08) et les règles de forme.
    pub fn valider(&self) -> Result<(), ErreurJet> {
        let code = self.code.nom();
        if !self.code.gravites_admises().contains(&self.gravite) {
            return Err(ErreurJet::GraviteNonAdmise {
                code,
                gravite: self.gravite.code(),
            });
        }
        if !self.code.autorise_pour(self.source_id.nature()) {
            return Err(ErreurJet::ChaineNonAutorisee {
                code,
                source_id: self.source_id.as_str().to_owned(),
            });
        }
        // CLAUDE.md règle 4 : formation strictement isolée.
        if self.mode != self.source_id.mode() {
            return Err(ErreurJet::ModeIncoherent {
                mode: self.mode.code(),
                source_id: self.source_id.as_str().to_owned(),
            });
        }
        if !(-720..=840).contains(&self.tz_min) {
            return Err(ErreurJet::ValeurInvalide {
                champ: "tz_min",
                raison: format!("{} hors de −720..=840", self.tz_min),
            });
        }
        let libelles = [
            Some(&self.libelle_source),
            self.operateur.as_ref().map(|o| &o.nom_affiche),
            self.responsable.as_ref().map(|o| &o.nom_affiche),
        ];
        for libelle in libelles.into_iter().flatten() {
            if libelle.chars().count() > LONGUEUR_MAX_LIBELLE || libelle.is_empty() {
                return Err(ErreurJet::ValeurInvalide {
                    champ: "libelle",
                    raison: format!("1 à {LONGUEUR_MAX_LIBELLE} caractères attendus"),
                });
            }
        }
        if let Some(champs) = self.code.champs_details() {
            for (champ, obligatoire) in &champs {
                if *obligatoire && !self.details.contains_key(*champ) {
                    return Err(ErreurJet::DetailManquant { code, champ });
                }
            }
            if let Some(inconnu) = self
                .details
                .keys()
                .find(|k| !champs.iter().any(|(c, _)| c == k))
            {
                return Err(ErreurJet::DetailInconnu {
                    code,
                    champ: inconnu.clone(),
                });
            }
        }
        // Auteur d'une action d'administration (LEG-INALT-02) : objet AuteurAction ; un texte seul
        // reste admis pour PARAM_MODIFIE / PARAM_FISCAL_MODIFIE (forme antérieure).
        if let Some(auteur) = self.details.get("auteur")
            && matches!(
                self.code,
                CodeJet::ParamModifie
                    | CodeJet::ParamFiscalModifie
                    | CodeJet::ReferentielPublie
                    | CodeJet::Export
            )
        {
            let texte_admis = matches!(
                self.code,
                CodeJet::ParamModifie | CodeJet::ParamFiscalModifie
            ) && matches!(auteur, ValeurCanonique::Chaine(t) if !t.is_empty());
            if !texte_admis {
                crate::auteur::AuteurAction::depuis_valeur(auteur).map_err(|e| {
                    ErreurJet::ValeurInvalide {
                        champ: "auteur",
                        raison: e.to_string(),
                    }
                })?;
            }
        }
        // INV-INALT-04 (partie locale) : un miroir cite l'enregistrement reflété.
        if !self.code.miroir_de().is_empty()
            && !self.refs.iter().any(|r| r.role == RoleRef::MiroirDe)
        {
            return Err(ErreurJet::MiroirSansReference(code));
        }
        if self.code == CodeJet::EntreeEcole && self.responsable.is_none() {
            return Err(ErreurJet::ResponsableRequis(code));
        }
        Ok(())
    }

    /// Valeur canonique `JetCanonV1`.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut m: BTreeMap<String, ValeurCanonique> = BTreeMap::new();
        let mut inserer = |cle: &str, valeur: ValeurCanonique| {
            m.insert(cle.to_owned(), valeur);
        };
        inserer(
            "t",
            ValeurCanonique::Chaine(TypeEnr::JET.as_str().to_owned()),
        );
        inserer("v", ValeurCanonique::Entier(i64::from(CANON_V)));
        inserer("code", ValeurCanonique::Chaine(self.code.nom().to_owned()));
        inserer("code_v", ValeurCanonique::Entier(i64::from(CODE_V)));
        inserer(
            "gravite",
            ValeurCanonique::Chaine(self.gravite.code().to_owned()),
        );
        inserer(
            "horodatage",
            ValeurCanonique::Chaine(self.horodatage.en_rfc3339()),
        );
        inserer("tz_min", ValeurCanonique::Entier(i64::from(self.tz_min)));
        inserer(
            "date_metier",
            ValeurCanonique::Chaine(self.date_metier.en_texte()),
        );
        inserer(
            "source",
            ValeurCanonique::objet([
                (
                    "source_id",
                    ValeurCanonique::Chaine(self.source_id.as_str().to_owned()),
                ),
                (
                    "libelle",
                    ValeurCanonique::Chaine(self.libelle_source.clone()),
                ),
            ]),
        );
        let operateur = |o: &RefOperateur| {
            ValeurCanonique::objet([
                ("id", ValeurCanonique::Chaine(o.id.clone())),
                (
                    "nom_affiche",
                    ValeurCanonique::Chaine(o.nom_affiche.clone()),
                ),
            ])
        };
        if let Some(o) = &self.operateur {
            inserer("operateur", operateur(o));
        }
        if let Some(o) = &self.responsable {
            inserer("responsable", operateur(o));
        }
        if let Some(s) = &self.session {
            inserer(
                "session",
                ValeurCanonique::objet([
                    (
                        "source_id",
                        ValeurCanonique::Chaine(s.source_id.as_str().to_owned()),
                    ),
                    ("seq", entier_u64(s.seq.get())),
                ]),
            );
        }
        let refs = self
            .refs
            .iter()
            .map(|r| {
                ValeurCanonique::objet([
                    (
                        "source_id",
                        ValeurCanonique::Chaine(r.reference.source_id.as_str().to_owned()),
                    ),
                    ("seq", entier_u64(r.reference.seq.get())),
                    ("hash", ValeurCanonique::Chaine(r.reference.hash.en_hex())),
                    ("role", ValeurCanonique::Chaine(r.role.code().to_owned())),
                ])
            })
            .collect();
        inserer("refs", ValeurCanonique::Tableau(refs));
        inserer("details", ValeurCanonique::Objet(self.details.clone()));
        inserer(
            "version_logicielle",
            ValeurCanonique::Chaine(self.version_logicielle.as_str().to_owned()),
        );
        inserer("mode", ValeurCanonique::Chaine(self.mode.code().to_owned()));
        ValeurCanonique::Objet(m)
    }

    /// Octets canoniques de l'événement (valide d'abord l'événement).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurJet> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur())?)
    }

    /// Relit un canon `JetCanonV1` (strict : champ inconnu refusé). Ne valide pas le catalogue :
    /// appeler [`EvenementJet::valider`].
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurJet> {
        let ValeurCanonique::Objet(m) = canon::decoder(octets)? else {
            return Err(ErreurJet::ValeurInvalide {
                champ: "racine",
                raison: "objet attendu".to_owned(),
            });
        };
        let mut c = Champs(m);
        if c.chaine("t")? != TypeEnr::JET.as_str() {
            return Err(ErreurJet::ValeurInvalide {
                champ: "t",
                raison: "JET attendu".to_owned(),
            });
        }
        if c.entier("v")? != i64::from(CANON_V) {
            return Err(ErreurJet::ValeurInvalide {
                champ: "v",
                raison: "version de canon non prise en charge".to_owned(),
            });
        }
        let nom = c.chaine("code")?;
        let code = CodeJet::depuis_nom(&nom).ok_or(ErreurJet::CodeInconnu(nom))?;
        let code_v = c.entier("code_v")?;
        if code_v != i64::from(CODE_V) {
            return Err(ErreurJet::CodeVNonPrise(code_v));
        }
        let gravite_texte = c.chaine("gravite")?;
        let gravite = Gravite::depuis_code(&gravite_texte).ok_or(ErreurJet::ValeurInvalide {
            champ: "gravite",
            raison: gravite_texte,
        })?;
        let horodatage = Horodatage::depuis_rfc3339(&c.chaine("horodatage")?)?;
        let tz_min = i16::try_from(c.entier("tz_min")?).map_err(|_| ErreurJet::ValeurInvalide {
            champ: "tz_min",
            raison: "hors plage".to_owned(),
        })?;
        let date_metier = DateMetier::depuis_texte(&c.chaine("date_metier")?)?;
        let mut source = Champs(c.objet("source")?);
        let source_id = SourceId::nouveau(&source.chaine("source_id")?)?;
        let libelle_source = source.chaine("libelle")?;
        source.terminer()?;
        let operateur = c
            .facultatif("operateur")
            .map(|v| lire_operateur(v, "operateur"))
            .transpose()?;
        let responsable = c
            .facultatif("responsable")
            .map(|v| lire_operateur(v, "responsable"))
            .transpose()?;
        let session = match c.facultatif("session") {
            None => None,
            Some(v) => {
                let mut s = Champs(en_objet(v, "session")?);
                let session = RefSession {
                    source_id: SourceId::nouveau(&s.chaine("source_id")?)?,
                    seq: lire_seq(s.entier("seq")?)?,
                };
                s.terminer()?;
                Some(session)
            }
        };
        let refs = match c.obligatoire("refs")? {
            ValeurCanonique::Tableau(elements) => elements
                .into_iter()
                .map(lire_ref)
                .collect::<Result<Vec<_>, _>>()?,
            _ => {
                return Err(ErreurJet::ValeurInvalide {
                    champ: "refs",
                    raison: "tableau attendu".to_owned(),
                });
            }
        };
        let details = c.objet("details")?;
        let version_logicielle = VersionLogicielle::nouvelle(&c.chaine("version_logicielle")?)?;
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or(ErreurJet::ValeurInvalide {
            champ: "mode",
            raison: mode_texte,
        })?;
        c.terminer()?;
        Ok(EvenementJet {
            code,
            gravite,
            horodatage,
            tz_min,
            date_metier,
            source_id,
            libelle_source,
            operateur,
            responsable,
            session,
            refs,
            details,
            version_logicielle,
            mode,
        })
    }
}

fn entier_u64(v: u64) -> ValeurCanonique {
    // Seq est borné à 2^53 − 1 : la conversion ne peut pas échouer.
    ValeurCanonique::Entier(i64::try_from(v).unwrap_or(i64::MAX))
}

fn lire_seq(v: i64) -> Result<Seq, ErreurJet> {
    let v = u64::try_from(v).map_err(|_| ErreurJet::ValeurInvalide {
        champ: "seq",
        raison: "négatif".to_owned(),
    })?;
    Ok(Seq::depuis_lecture(v)?)
}

fn en_objet(
    v: ValeurCanonique,
    champ: &'static str,
) -> Result<BTreeMap<String, ValeurCanonique>, ErreurJet> {
    match v {
        ValeurCanonique::Objet(m) => Ok(m),
        _ => Err(ErreurJet::ValeurInvalide {
            champ,
            raison: "objet attendu".to_owned(),
        }),
    }
}

fn lire_operateur(v: ValeurCanonique, champ: &'static str) -> Result<RefOperateur, ErreurJet> {
    let mut o = Champs(en_objet(v, champ)?);
    let operateur = RefOperateur {
        id: o.chaine("id")?,
        nom_affiche: o.chaine("nom_affiche")?,
    };
    o.terminer()?;
    Ok(operateur)
}

fn lire_ref(v: ValeurCanonique) -> Result<RefJet, ErreurJet> {
    let mut r = Champs(en_objet(v, "refs")?);
    let source_id = SourceId::nouveau(&r.chaine("source_id")?)?;
    let seq = lire_seq(r.entier("seq")?)?;
    let hash =
        Empreinte512::depuis_hex(&r.chaine("hash")?).map_err(|e| ErreurJet::ValeurInvalide {
            champ: "hash",
            raison: e.to_string(),
        })?;
    let role_texte = r.chaine("role")?;
    let role = RoleRef::depuis_code(&role_texte).ok_or(ErreurJet::ValeurInvalide {
        champ: "role",
        raison: role_texte,
    })?;
    r.terminer()?;
    Ok(RefJet {
        reference: RefEnregistrement {
            source_id,
            seq,
            hash,
        },
        role,
    })
}

/// Extracteur de champs d'un objet : chaque champ lu est retiré ; [`Champs::terminer`] refuse
/// les champs restants (schéma fermé, équivalent de `deny_unknown_fields`).
struct Champs(BTreeMap<String, ValeurCanonique>);

impl Champs {
    fn obligatoire(&mut self, cle: &'static str) -> Result<ValeurCanonique, ErreurJet> {
        self.0.remove(cle).ok_or(ErreurJet::ChampManquant(cle))
    }

    fn facultatif(&mut self, cle: &'static str) -> Option<ValeurCanonique> {
        self.0.remove(cle)
    }

    fn chaine(&mut self, cle: &'static str) -> Result<String, ErreurJet> {
        match self.obligatoire(cle)? {
            ValeurCanonique::Chaine(s) => Ok(s),
            _ => Err(ErreurJet::ValeurInvalide {
                champ: cle,
                raison: "chaîne attendue".to_owned(),
            }),
        }
    }

    fn entier(&mut self, cle: &'static str) -> Result<i64, ErreurJet> {
        match self.obligatoire(cle)? {
            ValeurCanonique::Entier(n) => Ok(n),
            _ => Err(ErreurJet::ValeurInvalide {
                champ: cle,
                raison: "entier attendu".to_owned(),
            }),
        }
    }

    fn objet(&mut self, cle: &'static str) -> Result<BTreeMap<String, ValeurCanonique>, ErreurJet> {
        en_objet(self.obligatoire(cle)?, cle)
    }

    fn terminer(self) -> Result<(), ErreurJet> {
        match self.0.into_keys().next() {
            Some(cle) => Err(ErreurJet::ChampInconnu(cle)),
            None => Ok(()),
        }
    }
}

/// Valide et scelle un événement dans la chaîne de sa source (même chaîne que les ventes).
/// Ne modifie pas l'état : appeler [`EtatChaine::avancer`] après validation durable.
pub fn sceller_evenement(
    etat: &EtatChaine,
    evenement: &EvenementJet,
    politique: &PolitiqueVerification,
    signataires: &[&dyn Signataire],
) -> Result<EnregistrementScelle, ErreurJet> {
    if evenement.source_id != *etat.source_id() {
        return Err(ErreurJet::SourceIncoherente {
            evenement: evenement.source_id.as_str().to_owned(),
            chaine: etat.source_id().as_str().to_owned(),
        });
    }
    let canon = evenement.canoniser()?;
    Ok(etat.sceller(TypeEnr::JET, canon, politique, signataires)?)
}

/// Règles du journal sur la suite des événements JET d'une source (les enregistrements d'autres
/// types sont ignorés) :
/// - INV-INALT-14 : un changement de `version_logicielle` est porté par `VERSION_LOGICIEL`,
///   éventuellement précédé de `SIGNATURE_ORPHELINE` et `DEMARRAGE` (INA § 6.3 règle 4) ;
/// - INV-INALT-09 : pas de recul d'horloge au-delà de `tolerance_ms`, sauf `HEURE_CORRIGEE`.
///
/// Les événements illisibles sont ignorés ici (déjà signalés par `verifier_chaine`).
#[must_use]
pub fn verifier_journal(
    enregistrements: &[EnregistrementScelle],
    tolerance_ms: u32,
) -> Vec<Anomalie> {
    let mut anomalies = Vec::new();
    let mut precedent: Option<EvenementJet> = None;
    let mut version_a_justifier: Option<(String, String)> = None;
    for (index, enregistrement) in enregistrements.iter().enumerate() {
        if enregistrement.en_tete.type_enr != TypeEnr::JET {
            continue;
        }
        let Ok(evenement) = EvenementJet::depuis_canon(&enregistrement.canon) else {
            continue;
        };
        let seq = Some(enregistrement.en_tete.seq.get());
        if let Some(p) = &precedent {
            if p.version_logicielle != evenement.version_logicielle {
                if let Some((ancienne, nouvelle)) = version_a_justifier.take() {
                    anomalies.push(Anomalie {
                        index,
                        seq,
                        nature: NatureAnomalie::VersionNonJustifiee { ancienne, nouvelle },
                    });
                }
                version_a_justifier = Some((
                    p.version_logicielle.as_str().to_owned(),
                    evenement.version_logicielle.as_str().to_owned(),
                ));
            }
            let recul = p
                .horodatage
                .ms_unix()
                .saturating_sub(evenement.horodatage.ms_unix());
            if recul > i64::from(tolerance_ms) && evenement.code != CodeJet::HeureCorrigee {
                anomalies.push(Anomalie {
                    index,
                    seq,
                    nature: NatureAnomalie::HorodatageRecule { recul_ms: recul },
                });
            }
        }
        if let Some((ancienne, nouvelle)) = version_a_justifier.take() {
            match evenement.code {
                CodeJet::VersionLogiciel => {}
                CodeJet::SignatureOrpheline | CodeJet::Demarrage => {
                    version_a_justifier = Some((ancienne, nouvelle))
                }
                _ => anomalies.push(Anomalie {
                    index,
                    seq,
                    nature: NatureAnomalie::VersionNonJustifiee { ancienne, nouvelle },
                }),
            }
        }
        precedent = Some(evenement);
    }
    if let Some((ancienne, nouvelle)) = version_a_justifier {
        anomalies.push(Anomalie {
            index: enregistrements.len(),
            seq: None,
            nature: NatureAnomalie::VersionNonJustifiee { ancienne, nouvelle },
        });
    }
    anomalies
}
