// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Ancrage externe des têtes de chaîne (F-FIS-15, TECH-JET-01, LEG-INALT-02).
//!
//! Un **ancrage** fige, à un instant donné, la tête (`seq`, hash SHA-512) de chaque chaîne
//! fiscale dans un document texte ouvert `TILO-ANCRAGE/1`. Son SHA-512 est horodaté par une
//! TSA RFC 3161 et le document est déposé hors de la base (stockage WORM) : un administrateur
//! qui tronquerait la queue d'une chaîne, ou la réécrirait entièrement avec ses propres clés,
//! serait trahi par la comparaison avec l'ancrage, conservé hors de sa portée.
//!
//! Module pur (sans I/O) : la production (horodatage, dépôt) vit dans `tilo-archivage`, la
//! comparaison hors ligne dans `tilo-verify export --ancrage`.
//!
//! Format (UTF-8, fins de ligne `\n`, une ligne par champ, sources triées) :
//!
//! ```text
//! TILO-ANCRAGE/1
//! horodatage 2026-12-21T23:00:00.000Z
//! tete SRV-A 42 <sha512 hexadécimal>
//! tete P-1-1 1337 <sha512 hexadécimal>
//! ```

use std::collections::BTreeMap;

use crate::hachage::{Empreinte512, sha512};
use crate::numerotation::{Seq, SourceId};
use crate::temps::Horodatage;

/// Identifiant du format.
pub const FORMAT_ANCRAGE: &str = "TILO-ANCRAGE/1";

/// Erreur de construction ou de lecture d'un ancrage.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ErreurAncrage {
    /// Aucun tête à ancrer.
    #[error("ancrage sans aucune tête de chaîne")]
    Vide,
    /// Une source apparaît deux fois.
    #[error("source {0} ancrée deux fois")]
    Doublon(String),
    /// Document illisible.
    #[error("ancrage illisible, ligne {ligne} : {detail}")]
    Illisible {
        /// Ligne (1-based).
        ligne: usize,
        /// Détail.
        detail: String,
    },
}

/// Tête de chaîne ancrée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeteAncree {
    /// Source.
    pub source_id: SourceId,
    /// Dernier `seq` de la chaîne à l'instant de l'ancrage.
    pub seq: Seq,
    /// Hash de l'enregistrement `seq`.
    pub hash: Empreinte512,
}

/// Ancrage des têtes de chaîne à un instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancrage {
    /// Instant de l'ancrage (horloge du producteur ; la date probante est celle du jeton TSA).
    pub horodatage: Horodatage,
    /// Têtes, triées par source, sans doublon.
    tetes: Vec<TeteAncree>,
}

/// Écart constaté entre un ancrage et les chaînes présentées.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcartAncrage {
    /// L'enregistrement ancré est absent : chaîne tronquée (ou source entière absente).
    Troncature {
        /// Source.
        source_id: SourceId,
        /// `seq` ancré introuvable.
        seq_ancre: Seq,
    },
    /// L'enregistrement ancré existe mais son hash diffère : chaîne réécrite.
    Divergence {
        /// Source.
        source_id: SourceId,
        /// `seq` ancré.
        seq: Seq,
    },
}

impl std::fmt::Display for EcartAncrage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Troncature {
                source_id,
                seq_ancre,
            } => write!(
                f,
                "source {}: l'enregistrement {} ancré est absent (chaîne tronquée)",
                source_id.as_str(),
                seq_ancre.get()
            ),
            Self::Divergence { source_id, seq } => write!(
                f,
                "source {}: l'enregistrement {} diffère de celui qui a été ancré (chaîne réécrite)",
                source_id.as_str(),
                seq.get()
            ),
        }
    }
}

impl Ancrage {
    /// Construit un ancrage (têtes triées par source ; doublon ou liste vide refusés).
    ///
    /// # Errors
    /// [`ErreurAncrage::Vide`], [`ErreurAncrage::Doublon`].
    pub fn nouveau(horodatage: Horodatage, tetes: Vec<TeteAncree>) -> Result<Self, ErreurAncrage> {
        if tetes.is_empty() {
            return Err(ErreurAncrage::Vide);
        }
        let mut par_source = BTreeMap::new();
        for t in tetes {
            let cle = t.source_id.as_str().to_owned();
            if par_source.insert(cle.clone(), t).is_some() {
                return Err(ErreurAncrage::Doublon(cle));
            }
        }
        Ok(Self {
            horodatage,
            tetes: par_source.into_values().collect(),
        })
    }

    /// Têtes ancrées, triées par source.
    #[must_use]
    pub fn tetes(&self) -> &[TeteAncree] {
        &self.tetes
    }

    /// Document texte canonique (seule représentation horodatée et déposée).
    #[must_use]
    pub fn en_texte(&self) -> String {
        let mut s = format!(
            "{FORMAT_ANCRAGE}\nhorodatage {}\n",
            self.horodatage.en_rfc3339()
        );
        for t in &self.tetes {
            s.push_str(&format!(
                "tete {} {} {}\n",
                t.source_id.as_str(),
                t.seq.get(),
                t.hash.en_hex()
            ));
        }
        s
    }

    /// SHA-512 du document : empreinte soumise à la TSA (ADR 0001).
    #[must_use]
    pub fn empreinte(&self) -> Empreinte512 {
        sha512(self.en_texte().as_bytes())
    }

    /// Relit un document ; il doit être exactement canonique (relu puis réécrit à l'identique),
    /// sinon son empreinte ne correspondrait plus au jeton d'horodatage.
    ///
    /// # Errors
    /// [`ErreurAncrage::Illisible`] et les erreurs de [`Ancrage::nouveau`].
    pub fn depuis_texte(texte: &str) -> Result<Self, ErreurAncrage> {
        let illisible = |ligne: usize, detail: &str| ErreurAncrage::Illisible {
            ligne,
            detail: detail.to_owned(),
        };
        let mut lignes = texte.split('\n').enumerate();
        match lignes.next() {
            Some((_, l)) if l == FORMAT_ANCRAGE => {}
            _ => return Err(illisible(1, "en-tête TILO-ANCRAGE/1 attendu")),
        }
        let horodatage = match lignes.next() {
            Some((i, l)) => {
                let h = l
                    .strip_prefix("horodatage ")
                    .ok_or_else(|| illisible(i + 1, "ligne « horodatage » attendue"))?;
                Horodatage::depuis_rfc3339(h).map_err(|e| illisible(i + 1, &e.to_string()))?
            }
            None => return Err(illisible(2, "ligne « horodatage » manquante")),
        };
        let mut tetes = Vec::new();
        for (i, l) in lignes {
            if l.is_empty() {
                continue;
            }
            let mut champs = l.split(' ');
            let (Some("tete"), Some(s), Some(seq), Some(h), None) = (
                champs.next(),
                champs.next(),
                champs.next(),
                champs.next(),
                champs.next(),
            ) else {
                return Err(illisible(i + 1, "« tete SOURCE SEQ HASH » attendu"));
            };
            let source_id = SourceId::nouveau(s).map_err(|e| illisible(i + 1, &e.to_string()))?;
            let seq = seq
                .parse::<u64>()
                .map_err(|e| illisible(i + 1, &e.to_string()))
                .and_then(|n| {
                    Seq::depuis_lecture(n).map_err(|e| illisible(i + 1, &e.to_string()))
                })?;
            let hash = Empreinte512::depuis_hex(h).map_err(|e| illisible(i + 1, &e.to_string()))?;
            tetes.push(TeteAncree {
                source_id,
                seq,
                hash,
            });
        }
        let ancrage = Self::nouveau(horodatage, tetes)?;
        if ancrage.en_texte() != texte {
            return Err(illisible(
                0,
                "document non canonique (ordre, espaces ou fin de ligne)",
            ));
        }
        Ok(ancrage)
    }

    /// Compare l'ancrage aux chaînes présentées : `hash_de(source, seq)` rend le hash de
    /// l'enregistrement `seq` de la source, ou `None` s'il est absent. Une chaîne qui a
    /// grandi depuis l'ancrage est conforme ; une queue tronquée ou réécrite ne l'est pas.
    #[must_use]
    pub fn controler<F>(&self, hash_de: F) -> Vec<EcartAncrage>
    where
        F: Fn(&SourceId, Seq) -> Option<Empreinte512>,
    {
        self.tetes
            .iter()
            .filter_map(|t| match hash_de(&t.source_id, t.seq) {
                None => Some(EcartAncrage::Troncature {
                    source_id: t.source_id.clone(),
                    seq_ancre: t.seq,
                }),
                Some(h) if h != t.hash => Some(EcartAncrage::Divergence {
                    source_id: t.source_id.clone(),
                    seq: t.seq,
                }),
                Some(_) => None,
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn tete(s: &str, seq: u64, octet: u8) -> TeteAncree {
        TeteAncree {
            source_id: SourceId::nouveau(s).unwrap(),
            seq: Seq::depuis_lecture(seq).unwrap(),
            hash: sha512(&[octet]),
        }
    }

    fn ancrage() -> Ancrage {
        Ancrage::nouveau(
            Horodatage::depuis_ms_unix(1_798_000_000_000).unwrap(),
            vec![tete("SRV-A", 3, 9), tete("P-1-1", 10, 1)],
        )
        .unwrap()
    }

    #[test]
    fn texte_aller_retour_et_tri() {
        let a = ancrage();
        let t = a.en_texte();
        assert!(t.starts_with("TILO-ANCRAGE/1\nhorodatage "));
        assert_eq!(a.tetes()[0].source_id.as_str(), "P-1-1");
        assert_eq!(Ancrage::depuis_texte(&t).unwrap(), a);
        assert_eq!(a.empreinte(), sha512(t.as_bytes()));
    }

    #[test]
    fn document_non_canonique_refuse() {
        let t = ancrage().en_texte().replace('\n', "\r\n");
        assert!(Ancrage::depuis_texte(&t).is_err());
        let t = ancrage().en_texte() + "\n";
        assert!(Ancrage::depuis_texte(&t).is_err());
    }

    #[test]
    fn vide_et_doublon_refuses() {
        let h = Horodatage::depuis_ms_unix(0).unwrap();
        assert_eq!(Ancrage::nouveau(h, vec![]), Err(ErreurAncrage::Vide));
        assert!(matches!(
            Ancrage::nouveau(h, vec![tete("P-1-1", 1, 1), tete("P-1-1", 2, 2)]),
            Err(ErreurAncrage::Doublon(_))
        ));
    }

    /// Critère d'acceptation F-FIS-15 : une troncature de la queue de chaîne est détectée.
    #[test]
    fn troncature_et_reecriture_detectees() {
        let a = ancrage();
        // Chaînes intactes et prolongées : aucun écart.
        let intact = |s: &SourceId, seq: Seq| match (s.as_str(), seq.get()) {
            ("P-1-1", 10) => Some(sha512(&[1])),
            ("SRV-A", 3) => Some(sha512(&[9])),
            _ => None,
        };
        assert!(a.controler(intact).is_empty());
        // 1-1 tronquée à 9 enregistrements, SRV-A réécrite.
        let altere = |s: &SourceId, seq: Seq| match (s.as_str(), seq.get()) {
            ("SRV-A", 3) => Some(sha512(&[7])),
            _ => None,
        };
        let ecarts = a.controler(altere);
        assert_eq!(ecarts.len(), 2);
        assert!(matches!(ecarts[0], EcartAncrage::Troncature { .. }));
        assert!(matches!(ecarts[1], EcartAncrage::Divergence { .. }));
        assert!(ecarts[0].to_string().contains("tronquée"));
    }
}
