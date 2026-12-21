// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Manifeste d'archive fiscale (\`manifeste.json\`, AR § 8) et canon de l'enregistrement
//! \`ARCHIVE\` de la chaîne \`SRV-A\` (AR § 9.5), **sans écrire le ZIP** (l'archiveur, propriétaire,
//! assemble le conteneur \`FR-TILO-ZIP/1\`, signe et horodate ; AR § 20.1).
//!
//! - [\`CouvertureArchive\`] : couverture d'une source = intervalle **contigu** de sa chaîne
//!   (AR § 4.2), avec hash d'entrée et de sortie, comptes par type, plages de \`num_doc\`, racine
//!   de Merkle des hashes dans l'ordre des \`seq\` et clôtures incluses ;
//! - [\`racine_archive\`] : racine de Merkle des racines de source triées par \`source_id\` (AR § 8.2) ;
//! - [\`ManifesteArchiveV1\`] : manifeste JCS (canon RFC 8785 restreint de [\`crate::canon\`]),
//!   encodage et lecture stricts (schéma fermé), contrôles de complétude internes ;
//! - [\`ArchiveCanonV1\`] : enregistrement \`ARCHIVE\` qui prouve dans la chaîne fiscale que la base
//!   a produit exactement cette archive (LEG-ARCH-01 à 03, TECH-ARCH-01).
//!
//! Écarts assumés avec l'exemple d'AR § 8.1 : \`chiffrement: null\` est **omis** quand l'archive
//! n'est pas chiffrée (le canon n'admet pas \`null\`, MS § 4.1) ; \`nb_par_type\` ne liste que les
//! types présents. Hash : SHA-512 seulement (ADR 0001).

use std::collections::BTreeMap;

use crate::canon::{self, CANON_V, ValeurCanonique};
use crate::chaine::{EnregistrementScelle, ErreurScellement, EtatChaine};
use crate::cloture::{Agregats, ClotureCanonV1, Niveau, Perpetuel};
use crate::domaine::Mode;
use crate::hachage::Empreinte512;
use crate::merkle;
use crate::numerotation::{NatureSource, NumDoc, Seq, Siren, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::schema::{
    Champs, ErreurSchema, Objet, code_valide, difference, entier_u64, invalide, somme, texte_valide,
};
use crate::signature::Signataire;
use crate::temps::{DateMetier, Horodatage};
use crate::ticket::lire_enum;

/// Format du manifeste.
pub const FORMAT: &str = "FR-TILO-ARCHIVE";
/// Version du format du manifeste.
pub const FORMAT_VERSION: i64 = 1;
/// Profil du conteneur (AR § 7.3).
pub const ZIP_PROFIL: &str = "FR-TILO-ZIP/1";
/// Algorithme d'empreinte des fichiers (ADR 0001).
pub const HASH_ALG: &str = "SHA-512";

/// Erreurs du manifeste et du canon \`ARCHIVE\`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurArchive {
    /// Schéma.
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
    /// Règle violée.
    #[error("{invariant} : {detail}")]
    Incoherence {
        /// Exigence concernée.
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
) -> Result<(), ErreurArchive> {
    if c {
        Ok(())
    } else {
        Err(ErreurArchive::Incoherence {
            invariant,
            detail: detail.into(),
        })
    }
}

/// Nature d'archive valide (AR § 4.1) : \`A\`, \`M01\`…\`M12\`, \`C<k>\` (2 chiffres ou plus),
/// \`D<aaaammjj>\`.
#[must_use]
pub fn nature_valide(nature: &str) -> bool {
    let chiffres = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match nature.split_at_checked(1) {
        Some(("A", "")) => true,
        Some(("M", r)) => r.len() == 2 && r.parse::<u8>().is_ok_and(|m| (1..=12).contains(&m)),
        Some(("C", r)) => r.len() >= 2 && r.len() <= 6 && chiffres(r),
        Some(("D", r)) => r.len() == 8 && chiffres(r),
        _ => false,
    }
}

// ---------------------------------------------------------------- couverture

/// Clôture d'une source incluse dans la couverture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClotureIncluse {
    /// Position.
    pub seq: Seq,
    /// Hash.
    pub hash: Empreinte512,
    /// Niveau (\`periode\`).
    pub periode: Niveau,
}

/// Couverture d'une source dans l'archive (AR § 4.2, § 8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouvertureArchive {
    /// Source.
    pub source_id: SourceId,
    /// Première position.
    pub seq_debut: Seq,
    /// Dernière position.
    pub seq_fin: Seq,
    /// Genèse ou hash de sortie de l'archive précédente de la série (= \`prev_hash\` du premier).
    pub prev_hash_entree: Empreinte512,
    /// Hash du dernier enregistrement couvert.
    pub hash_sortie: Empreinte512,
    /// Nombre d'enregistrements.
    pub nb_enregistrements: u64,
    /// Nombre par type présent.
    pub nb_par_type: BTreeMap<TypeEnr, u64>,
    /// Plage de \`num_doc\` par type présent.
    pub num_doc: BTreeMap<TypeEnr, (NumDoc, NumDoc)>,
    /// Racine de Merkle des hashes, dans l'ordre des \`seq\`.
    pub merkle_racine: Empreinte512,
    /// Clôtures de la source dans l'intervalle.
    pub clotures_incluses: Vec<ClotureIncluse>,
}

impl CouvertureArchive {
    /// Couverture d'une suite contiguë et non vide d'enregistrements d'une même source.
    pub fn depuis_enregistrements(
        enregistrements: &[EnregistrementScelle],
    ) -> Result<Self, ErreurArchive> {
        let (Some(premier), Some(dernier)) = (enregistrements.first(), enregistrements.last())
        else {
            return Err(ErreurArchive::Incoherence {
                invariant: "AR-4.2",
                detail: "couverture vide".to_owned(),
            });
        };
        let source = premier.en_tete.source_id.clone();
        let mut nb_par_type: BTreeMap<TypeEnr, u64> = BTreeMap::new();
        let mut num_doc: BTreeMap<TypeEnr, (NumDoc, NumDoc)> = BTreeMap::new();
        let mut clotures_incluses = Vec::new();
        let mut precedent: Option<&EnregistrementScelle> = None;
        for e in enregistrements {
            let h = &e.en_tete;
            exiger(h.source_id == source, "AR-4.2", "sources mélangées")?;
            if let Some(p) = precedent {
                exiger(
                    p.en_tete.seq.succ().ok() == Some(h.seq) && h.prev_hash == p.hash,
                    "AR-4.2",
                    "intervalle non contigu",
                )?;
            }
            precedent = Some(e);
            let n = nb_par_type.entry(h.type_enr.clone()).or_insert(0);
            *n = n.saturating_add(1);
            num_doc
                .entry(h.type_enr.clone())
                .and_modify(|(de, a)| {
                    *de = (*de).min(h.num_doc);
                    *a = (*a).max(h.num_doc);
                })
                .or_insert((h.num_doc, h.num_doc));
            if h.type_enr == TypeEnr::CLOTURE {
                let c = ClotureCanonV1::depuis_canon(&e.canon)?;
                clotures_incluses.push(ClotureIncluse {
                    seq: h.seq,
                    hash: e.hash,
                    periode: c.niveau,
                });
            }
        }
        let hashes: Vec<Empreinte512> = enregistrements.iter().map(|e| e.hash).collect();
        Ok(CouvertureArchive {
            seq_debut: premier.en_tete.seq,
            seq_fin: dernier.en_tete.seq,
            prev_hash_entree: premier.en_tete.prev_hash,
            hash_sortie: dernier.hash,
            nb_enregistrements: u64::try_from(enregistrements.len()).unwrap_or(u64::MAX),
            nb_par_type,
            num_doc,
            merkle_racine: merkle::racine(source.mode(), &hashes),
            clotures_incluses,
            source_id: source,
        })
    }

    fn valider(&self) -> Result<(), ErreurArchive> {
        let attendu = self
            .seq_fin
            .get()
            .checked_sub(self.seq_debut.get())
            .and_then(|d| d.checked_add(1));
        exiger(
            attendu == Some(self.nb_enregistrements),
            "AR-4.2",
            format!(
                "{} : nb_enregistrements ≠ seq_fin − seq_debut + 1",
                self.source_id
            ),
        )?;
        let total = self
            .nb_par_type
            .values()
            .try_fold(0u64, |a, n| a.checked_add(*n));
        exiger(
            total == Some(self.nb_enregistrements)
                && self.nb_par_type.keys().eq(self.num_doc.keys())
                && self.num_doc.values().all(|(de, a)| de <= a),
            "AR-8.1",
            format!("{} : nb_par_type ou num_doc incohérents", self.source_id),
        )?;
        exiger(
            self.clotures_incluses
                .windows(2)
                .all(|p| matches!(p, [a, b] if a.seq < b.seq))
                && self
                    .clotures_incluses
                    .iter()
                    .all(|c| c.seq >= self.seq_debut && c.seq <= self.seq_fin),
            "AR-8.1",
            format!("{} : clôtures incluses hors intervalle", self.source_id),
        )
    }

    fn valeur(&self) -> ValeurCanonique {
        let nb = ValeurCanonique::Tableau(
            self.nb_par_type
                .iter()
                .map(|(t, n)| {
                    Objet::new()
                        .ch("type_enr", t.as_str())
                        .val("nb", entier_u64(*n))
                        .fin()
                })
                .collect(),
        );
        let nd = ValeurCanonique::Tableau(
            self.num_doc
                .iter()
                .map(|(t, (de, a))| {
                    Objet::new()
                        .ch("type_enr", t.as_str())
                        .val("de", entier_u64(de.get()))
                        .val("a", entier_u64(a.get()))
                        .fin()
                })
                .collect(),
        );
        Objet::new()
            .ch("source_id", self.source_id.as_str())
            .val("seq_debut", entier_u64(self.seq_debut.get()))
            .val("seq_fin", entier_u64(self.seq_fin.get()))
            .ch("prev_hash_entree", &self.prev_hash_entree.en_hex())
            .ch("hash_sortie", &self.hash_sortie.en_hex())
            .val("nb_enregistrements", entier_u64(self.nb_enregistrements))
            .val("nb_par_type", nb)
            .val("num_doc", nd)
            .ch("merkle_racine", &self.merkle_racine.en_hex())
            .val(
                "clotures_incluses",
                ValeurCanonique::Tableau(
                    self.clotures_incluses
                        .iter()
                        .map(|c| {
                            Objet::new()
                                .val("seq", entier_u64(c.seq.get()))
                                .ch("hash", &c.hash.en_hex())
                                .ch("periode", c.periode.code())
                                .fin()
                        })
                        .collect(),
                ),
            )
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let source_id = c.source("source_id")?;
        let seq_debut = c.seq("seq_debut")?;
        let seq_fin = c.seq("seq_fin")?;
        let prev_hash_entree = c.empreinte("prev_hash_entree")?;
        let hash_sortie = c.empreinte("hash_sortie")?;
        let nb_enregistrements = c.naturel("nb_enregistrements")?;
        let mut nb_par_type = BTreeMap::new();
        for v in c.tableau("nb_par_type")? {
            let mut x = Champs::depuis(v, "nb_par_type")?;
            let t = TypeEnr::nouveau(&x.chaine("type_enr")?)?;
            let n: u64 = x.naturel("nb")?;
            x.terminer()?;
            if nb_par_type.insert(t.clone(), n).is_some()
                || nb_par_type.keys().next_back() != Some(&t)
            {
                return Err(invalide("nb_par_type", "types non triés ou en double"));
            }
        }
        let mut num_doc = BTreeMap::new();
        for v in c.tableau("num_doc")? {
            let mut x = Champs::depuis(v, "num_doc")?;
            let t = TypeEnr::nouveau(&x.chaine("type_enr")?)?;
            let de = NumDoc::depuis_lecture(x.naturel("de")?)?;
            let fin = NumDoc::depuis_lecture(x.naturel("a")?)?;
            x.terminer()?;
            if num_doc.insert(t.clone(), (de, fin)).is_some()
                || num_doc.keys().next_back() != Some(&t)
            {
                return Err(invalide("num_doc", "types non triés ou en double"));
            }
        }
        let merkle_racine = c.empreinte("merkle_racine")?;
        let clotures_incluses = c
            .tableau("clotures_incluses")?
            .into_iter()
            .map(|v| {
                let mut x = Champs::depuis(v, "clotures_incluses")?;
                let r = ClotureIncluse {
                    seq: x.seq("seq")?,
                    hash: x.empreinte("hash")?,
                    periode: lire_enum(&mut x, "periode", Niveau::depuis_code)?,
                };
                x.terminer()?;
                Ok(r)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        c.terminer()?;
        Ok(CouvertureArchive {
            source_id,
            seq_debut,
            seq_fin,
            prev_hash_entree,
            hash_sortie,
            nb_enregistrements,
            nb_par_type,
            num_doc,
            merkle_racine,
            clotures_incluses,
        })
    }
}

/// Racine de Merkle de l'archive : MTH des racines de source triées par \`source_id\` (AR § 8.2).
#[must_use]
pub fn racine_archive(mode: Mode, couvertures: &[CouvertureArchive]) -> Empreinte512 {
    let mut tri: Vec<&CouvertureArchive> = couvertures.iter().collect();
    tri.sort_by(|a, b| a.source_id.as_str().cmp(b.source_id.as_str()));
    let racines: Vec<Empreinte512> = tri.iter().map(|c| c.merkle_racine).collect();
    merkle::racine(mode, &racines)
}

// ---------------------------------------------------------------- totaux de contrôle

/// Résumé d'un perpétuel (\`perpetuel_debut\`, \`perpetuel_fin\`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerpetuelResume {
    /// Cumul signé TTC.
    pub ttc: i64,
    /// Cumul signé HT.
    pub ht: i64,
    /// Cumul des valeurs absolues TTC.
    pub abs_ttc: i64,
}

impl From<&Perpetuel> for PerpetuelResume {
    fn from(p: &Perpetuel) -> Self {
        PerpetuelResume {
            ttc: p.ttc,
            ht: p.ht,
            abs_ttc: p.abs_ttc,
        }
    }
}

impl PerpetuelResume {
    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ent("ttc", self.ttc)
            .ent("ht", self.ht)
            .ent("abs_ttc", self.abs_ttc)
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let r = PerpetuelResume {
            ttc: c.entier("ttc")?,
            ht: c.entier("ht")?,
            abs_ttc: c.entier("abs_ttc")?,
        };
        c.terminer()?;
        Ok(r)
    }
}

/// Ventilation d'un taux dans les totaux de contrôle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TauxControle {
    /// Base HT.
    pub base_ht: i64,
    /// TVA.
    pub tva: i64,
    /// TTC.
    pub ttc: i64,
}

/// Totaux de contrôle d'une source (AR § 8.1 \`totaux_controle.par_source\`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotauxSource {
    /// Source.
    pub source_id: SourceId,
    /// TTC de la période.
    pub periode_ttc: i64,
    /// HT de la période.
    pub periode_ht: i64,
    /// Par taux (points de base).
    pub par_taux: BTreeMap<u32, TauxControle>,
    /// Net par moyen de paiement.
    pub par_moyen: BTreeMap<String, i64>,
    /// Perpétuel au début de la couverture.
    pub perpetuel_debut: PerpetuelResume,
    /// Perpétuel à la fin de la couverture.
    pub perpetuel_fin: PerpetuelResume,
}

impl TotauxSource {
    /// Totaux de contrôle d'une source recalculés depuis les **clôtures journalières** (Z de la
    /// source, niveau J) de sa couverture (AR § 8.1, CLAUDE.md règle 5) : période = Σ des
    /// agrégats des Z (moteur unique, MS § 8.4), perpétuel de fin = grand total perpétuel du
    /// dernier Z, perpétuel de début = perpétuel du premier Z diminué de sa période (INV-CLO-04).
    ///
    /// `None` si la couverture ne contient aucun Z de la source (chaîne de serveur, poste sans
    /// journée close). Les tickets postérieurs au dernier Z (journée non close à la date de
    /// l'archive) ne sont pas comptés : ils le seront par l'archive suivante, avec leur Z.
    /// Même fonction pour l'archiveur et pour `tilo-verify` (recoupement).
    pub fn depuis_enregistrements(
        enregistrements: &[EnregistrementScelle],
    ) -> Result<Option<Self>, ErreurArchive> {
        let Some(source) = enregistrements.first().map(|e| e.en_tete.source_id.clone()) else {
            return Ok(None);
        };
        let mut z = Vec::new();
        for e in enregistrements {
            exiger(e.en_tete.source_id == source, "AR-4.2", "sources mélangées")?;
            if e.en_tete.type_enr != TypeEnr::CLOTURE {
                continue;
            }
            let c = ClotureCanonV1::depuis_canon(&e.canon)?;
            if c.niveau == Niveau::J && c.cible.source_id.as_ref() == Some(&source) {
                z.push(c);
            }
        }
        let (Some(premier), Some(dernier)) = (z.first(), z.last()) else {
            return Ok(None);
        };
        let mut periode = Agregats::vide();
        for c in &z {
            periode = periode.fusionner(&c.agregats)?;
        }
        let debut = PerpetuelResume {
            ttc: difference(premier.perpetuel.ttc, premier.agregats.ca.ttc)?,
            ht: difference(premier.perpetuel.ht, premier.agregats.ca.ht)?,
            abs_ttc: difference(premier.perpetuel.abs_ttc, premier.agregats.abs_ttc()?)?,
        };
        let mut t =
            TotauxSource::depuis_agregats(source, &periode, &dernier.perpetuel, &dernier.perpetuel);
        t.perpetuel_debut = debut;
        Ok(Some(t))
    }

    /// Totaux d'une source à partir des agrégats de la période (moteur unique, MS § 8.4) et des
    /// perpétuels de début et de fin.
    #[must_use]
    pub fn depuis_agregats(
        source_id: SourceId,
        agregats: &Agregats,
        debut: &Perpetuel,
        fin: &Perpetuel,
    ) -> Self {
        TotauxSource {
            source_id,
            periode_ttc: agregats.ca.ttc,
            periode_ht: agregats.ca.ht,
            par_taux: agregats
                .tva
                .iter()
                .map(|(t, v)| {
                    (
                        *t,
                        TauxControle {
                            base_ht: v.base_ht,
                            tva: v.tva,
                            ttc: v.ttc,
                        },
                    )
                })
                .collect(),
            par_moyen: agregats
                .reglements
                .iter()
                .map(|(m, v)| (m.clone(), v.net))
                .collect(),
            perpetuel_debut: debut.into(),
            perpetuel_fin: fin.into(),
        }
    }

    fn valider(&self) -> Result<(), ErreurArchive> {
        let ttc = self
            .par_taux
            .values()
            .try_fold(0i64, |a, v| somme(a, v.ttc));
        let moyens = self.par_moyen.values().try_fold(0i64, |a, v| somme(a, *v));
        let perp = somme(self.perpetuel_debut.ttc, self.periode_ttc);
        exiger(
            ttc == Ok(self.periode_ttc)
                && moyens == Ok(self.periode_ttc)
                && perp == Ok(self.perpetuel_fin.ttc)
                && self.par_moyen.keys().all(|m| code_valide(m)),
            "AR-4.2",
            format!("{} : totaux de contrôle incohérents", self.source_id),
        )
    }

    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("source_id", self.source_id.as_str())
            .ent("periode_ttc", self.periode_ttc)
            .ent("periode_ht", self.periode_ht)
            .val(
                "par_taux",
                ValeurCanonique::Tableau(
                    self.par_taux
                        .iter()
                        .map(|(t, v)| {
                            Objet::new()
                                .ent("taux_tva_bp", i64::from(*t))
                                .ent("base_ht", v.base_ht)
                                .ent("tva", v.tva)
                                .ent("ttc", v.ttc)
                                .fin()
                        })
                        .collect(),
                ),
            )
            .val(
                "par_moyen",
                ValeurCanonique::Tableau(
                    self.par_moyen
                        .iter()
                        .map(|(m, x)| Objet::new().ch("moyen", m).ent("montant", *x).fin())
                        .collect(),
                ),
            )
            .val("perpetuel_debut", self.perpetuel_debut.valeur())
            .val("perpetuel_fin", self.perpetuel_fin.valeur())
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let source_id = c.source("source_id")?;
        let periode_ttc = c.entier("periode_ttc")?;
        let periode_ht = c.entier("periode_ht")?;
        let mut par_taux = BTreeMap::new();
        for v in c.tableau("par_taux")? {
            let mut x = Champs::depuis(v, "par_taux")?;
            let t: u32 = x.naturel("taux_tva_bp")?;
            let r = TauxControle {
                base_ht: x.entier("base_ht")?,
                tva: x.entier("tva")?,
                ttc: x.entier("ttc")?,
            };
            x.terminer()?;
            if par_taux.insert(t, r).is_some() || par_taux.keys().next_back() != Some(&t) {
                return Err(invalide("par_taux", "taux non triés ou en double"));
            }
        }
        let mut par_moyen = BTreeMap::new();
        for v in c.tableau("par_moyen")? {
            let mut x = Champs::depuis(v, "par_moyen")?;
            let m = x.code("moyen")?;
            let montant = x.entier("montant")?;
            x.terminer()?;
            if par_moyen.insert(m.clone(), montant).is_some()
                || par_moyen.keys().next_back() != Some(&m)
            {
                return Err(invalide("par_moyen", "moyens non triés ou en double"));
            }
        }
        let r = TotauxSource {
            source_id,
            periode_ttc,
            periode_ht,
            par_taux,
            par_moyen,
            perpetuel_debut: PerpetuelResume::lire(c.objet("perpetuel_debut")?)?,
            perpetuel_fin: PerpetuelResume::lire(c.objet("perpetuel_fin")?)?,
        };
        c.terminer()?;
        Ok(r)
    }
}

// ---------------------------------------------------------------- manifeste

/// Établissement de l'assujetti listé dans le manifeste.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EtablissementArchive {
    /// SIRET.
    pub siret: String,
    /// Identifiant interne (\`E01\`).
    pub etab_id: String,
    /// Adresse.
    pub adresse: String,
}

/// Enregistrement qui a demandé l'archive (\`demande\`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemandeArchive {
    /// Source (\`SRV-A\` en général).
    pub source_id: SourceId,
    /// Position.
    pub seq: Seq,
    /// Hash.
    pub hash: Empreinte512,
    /// Opérateur (demande manuelle).
    pub operateur: Option<String>,
    /// Déclencheur codé (\`AUTO_CLOTURE_EXERCICE\`…).
    pub declencheur: String,
}

/// Fichier de l'archive décrit par le manifeste.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FichierArchive {
    /// Chemin dans le ZIP (\`/\`, ASCII).
    pub chemin: String,
    /// Taille en octets.
    pub taille: u64,
    /// Empreinte SHA-512.
    pub empreinte: Empreinte512,
    /// Nombre de lignes (JSONL, CSV).
    pub lignes: Option<u64>,
}

/// Archive précédente de la série (AR § 8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivePrecedente {
    /// Nom du fichier ZIP.
    pub nom: String,
    /// SHA-512 du ZIP.
    pub zip_sha512: Empreinte512,
    /// SHA-512 du manifeste.
    pub manifeste_sha512: Empreinte512,
}

/// Justificatif de conformité (certificat ou attestation, ADR 0003).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JustificationConformite {
    /// \`CERTIFICAT\` ou \`ATTESTATION\`.
    pub type_justification: String,
    /// Organisme.
    pub organisme: String,
    /// Référence.
    pub reference: String,
}

/// Manifeste \`FR-TILO-ARCHIVE\` v1 (AR § 8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifesteArchiveV1 {
    /// Nature (\`A\`, \`M01\`…, \`C01\`…, \`D20280314\`).
    pub nature: String,
    /// Nom du fichier ZIP.
    pub nom: String,
    /// SIREN de l'assujetti.
    pub siren: Siren,
    /// Raison sociale.
    pub raison_sociale: String,
    /// Établissements.
    pub etablissements: Vec<EtablissementArchive>,
    /// Exercice (début, fin).
    pub exercice: (DateMetier, DateMetier),
    /// Période métier descriptive (début, fin).
    pub periode_metier: (DateMetier, DateMetier),
    /// Demande.
    pub demande: DemandeArchive,
    /// Couverture par source, triée par \`source_id\`.
    pub couverture: Vec<CouvertureArchive>,
    /// Racine de Merkle de l'archive.
    pub merkle_racine_archive: Empreinte512,
    /// Totaux de contrôle par source.
    pub totaux_par_source: Vec<TotauxSource>,
    /// Fichiers (hors \`manifeste.*\`), triés par chemin.
    pub fichiers: Vec<FichierArchive>,
    /// Archive précédente de la série.
    pub archive_precedente: Option<ArchivePrecedente>,
    /// Politiques de vérification.
    pub politiques: Vec<String>,
    /// Versions de canon présentes.
    pub canon_versions: Vec<u16>,
    /// Versions logicielles présentes.
    pub versions_logicielles: Vec<String>,
    /// Version de l'archiveur.
    pub version_archiveur: String,
    /// Justificatif de conformité.
    pub justification_conformite: Option<JustificationConformite>,
    /// Racines PKI attendues (SHA-512 des SPKI) : post-quantique.
    pub racines_pq: Vec<Empreinte512>,
    /// Racines PKI attendues : classique.
    pub racines_cl: Vec<Empreinte512>,
    /// Instant de génération.
    pub genere_le: Horodatage,
    /// Fin de rétention WORM (≥ 10 ans, CLAUDE.md règle 6).
    pub retain_until: DateMetier,
    /// Mode école (étiquettes \`FR-TILO-ECOLE/…\`, préfixe \`ecole-\`).
    pub ecole: bool,
}

fn chemin_valide(c: &str) -> bool {
    (1..=255).contains(&c.len())
        && c.bytes().all(|b| b.is_ascii_graphic())
        && !c.starts_with('/')
        && !c.split('/').any(|p| p.is_empty() || p == "." || p == "..")
}

fn liste_hex(v: &[Empreinte512]) -> ValeurCanonique {
    ValeurCanonique::Tableau(
        v.iter()
            .map(|h| ValeurCanonique::chaine(&h.en_hex()))
            .collect(),
    )
}

fn liste_textes(v: &[String]) -> ValeurCanonique {
    ValeurCanonique::Tableau(v.iter().map(|s| ValeurCanonique::chaine(s)).collect())
}

fn lire_textes(v: Vec<ValeurCanonique>, champ: &str) -> Result<Vec<String>, ErreurSchema> {
    v.into_iter()
        .map(|x| match x {
            ValeurCanonique::Chaine(s) => Ok(s),
            _ => Err(invalide(champ, "chaîne attendue")),
        })
        .collect()
}

fn lire_hex(v: Vec<ValeurCanonique>, champ: &str) -> Result<Vec<Empreinte512>, ErreurSchema> {
    lire_textes(v, champ)?
        .iter()
        .map(|s| Empreinte512::depuis_hex(s).map_err(|e| invalide(champ, e.to_string())))
        .collect()
}

fn valeur_periode(p: (DateMetier, DateMetier)) -> ValeurCanonique {
    Objet::new()
        .ch("debut", &p.0.en_texte())
        .ch("fin", &p.1.en_texte())
        .fin()
}

fn lire_periode(mut c: Champs) -> Result<(DateMetier, DateMetier), ErreurSchema> {
    let p = (c.date("debut")?, c.date("fin")?);
    c.terminer()?;
    Ok(p)
}

fn strictement_croissant<T: PartialOrd>(v: impl IntoIterator<Item = T>) -> bool {
    let mut precedent: Option<T> = None;
    for x in v {
        if precedent.as_ref().is_some_and(|p| *p >= x) {
            return false;
        }
        precedent = Some(x);
    }
    true
}

impl ManifesteArchiveV1 {
    /// Mode des étiquettes de Merkle.
    #[must_use]
    pub const fn mode(&self) -> Mode {
        if self.ecole {
            Mode::Formation
        } else {
            Mode::Reel
        }
    }

    /// Contrôles internes (AR § 4.2, § 6.1, § 8.1, § 8.2) : nommage, tris, couverture contiguë,
    /// racine de Merkle de l'archive, totaux, rétention, mode école.
    pub fn valider(&self) -> Result<(), ErreurArchive> {
        exiger(nature_valide(&self.nature), "AR-4.1", "nature invalide")?;
        let prefixe = format!(
            "{}archive-{}-",
            if self.ecole { "ecole-" } else { "" },
            self.siren.as_str()
        );
        let suffixe_nature = format!("-{}-", self.nature);
        exiger(
            self.nom.starts_with(&prefixe)
                && self.nom.ends_with(".zip")
                && self.nom.contains(&suffixe_nature)
                && self.nom.bytes().all(|b| b.is_ascii_graphic()),
            "AR-6.1",
            "nom de l'archive non conforme",
        )?;
        exiger(
            texte_valide(&self.raison_sociale, 200)
                && self.etablissements.iter().all(|e| {
                    e.siret.len() == 14
                        && e.siret.starts_with(self.siren.as_str())
                        && e.siret.bytes().all(|b| b.is_ascii_digit())
                        && texte_valide(&e.etab_id, 32)
                        && texte_valide(&e.adresse, 200)
                })
                && strictement_croissant(self.etablissements.iter().map(|e| &e.siret)),
            "AR-8.1",
            "assujetti ou établissements",
        )?;
        exiger(
            self.exercice.0 <= self.exercice.1
                && self.periode_metier.0 <= self.periode_metier.1
                && self.exercice.0 <= self.periode_metier.0
                && self.periode_metier.1 <= self.exercice.1,
            "AR-4.1",
            "période métier hors de l'exercice",
        )?;
        exiger(
            code_valide(&self.demande.declencheur)
                && self
                    .demande
                    .operateur
                    .as_ref()
                    .is_none_or(|o| texte_valide(o, 64)),
            "AR-8.1",
            "demande",
        )?;
        // Couverture : non vide, triée par source, sources du même mode que l'archive.
        exiger(!self.couverture.is_empty(), "AR-4.2", "couverture vide")?;
        exiger(
            strictement_croissant(self.couverture.iter().map(|c| c.source_id.as_str())),
            "AR-8.1",
            "couverture non triée par source ou en double",
        )?;
        for c in &self.couverture {
            exiger(
                c.source_id.mode() == self.mode(),
                "CLAUDE.md-4",
                format!("{} : source d'un autre mode", c.source_id),
            )?;
            c.valider()?;
        }
        exiger(
            racine_archive(self.mode(), &self.couverture) == self.merkle_racine_archive,
            "AR-8.2",
            "racine de Merkle de l'archive",
        )?;
        exiger(
            strictement_croissant(self.totaux_par_source.iter().map(|t| t.source_id.as_str()))
                && self
                    .totaux_par_source
                    .iter()
                    .all(|t| self.couverture.iter().any(|c| c.source_id == t.source_id)),
            "AR-8.1",
            "totaux de contrôle d'une source non couverte",
        )?;
        for t in &self.totaux_par_source {
            t.valider()?;
        }
        exiger(
            strictement_croissant(self.fichiers.iter().map(|f| f.chemin.as_str()))
                && self
                    .fichiers
                    .iter()
                    .all(|f| chemin_valide(&f.chemin) && !f.chemin.starts_with("manifeste.")),
            "AR-8.1",
            "fichiers non triés, en double, hors arborescence ou manifeste.*",
        )?;
        if let Some(p) = &self.archive_precedente {
            exiger(
                p.nom.ends_with(".zip") && p.nom != self.nom,
                "AR-8.3",
                "archive précédente",
            )?;
        }
        exiger(
            !self.politiques.is_empty()
                && strictement_croissant(self.politiques.iter())
                && !self.canon_versions.is_empty()
                && strictement_croissant(self.canon_versions.iter())
                && strictement_croissant(self.versions_logicielles.iter())
                && texte_valide(&self.version_archiveur, 200),
            "AR-8.1",
            "politiques, versions de canon ou versions logicielles",
        )?;
        if let Some(j) = &self.justification_conformite {
            exiger(
                matches!(j.type_justification.as_str(), "CERTIFICAT" | "ATTESTATION")
                    && texte_valide(&j.organisme, 200)
                    && texte_valide(&j.reference, 200),
                "AR-8.1",
                "justification de conformité",
            )?;
        }
        exiger(
            !self.racines_pq.is_empty() && !self.racines_cl.is_empty(),
            "ADR-0001",
            "racines PKI post-quantique et classique toutes deux requises",
        )?;
        // CLAUDE.md règle 6 : conservation ≥ 10 ans après la fin de la période.
        let fin = self.periode_metier.1;
        let minimum = DateMetier::nouvelle(fin.annee().saturating_add(10), fin.mois(), 1)
            .map_err(ErreurSchema::from)?;
        exiger(
            self.retain_until >= minimum,
            "LEG-CONS-01",
            "rétention inférieure à 10 ans",
        )
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut ta = 0i64;
        let mut perp = 0i64;
        for t in &self.totaux_par_source {
            ta = ta.saturating_add(t.periode_ttc);
            perp = perp.saturating_add(t.perpetuel_fin.ttc);
        }
        Objet::new()
            .ch("format", FORMAT)
            .ent("format_version", FORMAT_VERSION)
            .ch("zip_profil", ZIP_PROFIL)
            .ch("nature", &self.nature)
            .ch("nom", &self.nom)
            .val(
                "assujetti",
                Objet::new()
                    .ch("siren", self.siren.as_str())
                    .ch("raison_sociale", &self.raison_sociale)
                    .val(
                        "etablissements",
                        ValeurCanonique::Tableau(
                            self.etablissements
                                .iter()
                                .map(|e| {
                                    Objet::new()
                                        .ch("siret", &e.siret)
                                        .ch("etab_id", &e.etab_id)
                                        .ch("adresse", &e.adresse)
                                        .fin()
                                })
                                .collect(),
                        ),
                    )
                    .fin(),
            )
            .val("exercice", valeur_periode(self.exercice))
            .val("periode_metier", valeur_periode(self.periode_metier))
            .val(
                "demande",
                Objet::new()
                    .ch("source_id", self.demande.source_id.as_str())
                    .val("seq", entier_u64(self.demande.seq.get()))
                    .ch("hash", &self.demande.hash.en_hex())
                    .opt_ch("operateur", self.demande.operateur.as_deref())
                    .ch("declencheur", &self.demande.declencheur)
                    .fin(),
            )
            .val(
                "couverture",
                ValeurCanonique::Tableau(
                    self.couverture
                        .iter()
                        .map(CouvertureArchive::valeur)
                        .collect(),
                ),
            )
            .ch(
                "merkle_racine_archive",
                &self.merkle_racine_archive.en_hex(),
            )
            .val(
                "totaux_controle",
                Objet::new()
                    .val(
                        "par_source",
                        ValeurCanonique::Tableau(
                            self.totaux_par_source
                                .iter()
                                .map(TotauxSource::valeur)
                                .collect(),
                        ),
                    )
                    .val(
                        "assujetti",
                        Objet::new()
                            .ent("periode_ttc", ta)
                            .ent("perpetuel_fin_ttc", perp)
                            .fin(),
                    )
                    .fin(),
            )
            .val(
                "fichiers",
                ValeurCanonique::Tableau(
                    self.fichiers
                        .iter()
                        .map(|f| {
                            Objet::new()
                                .ch("chemin", &f.chemin)
                                .val("taille", entier_u64(f.taille))
                                .ch("hash_alg", HASH_ALG)
                                .ch("empreinte", &f.empreinte.en_hex())
                                .opt_val("lignes", f.lignes.map(entier_u64))
                                .fin()
                        })
                        .collect(),
                ),
            )
            .opt_val(
                "archive_precedente",
                self.archive_precedente.as_ref().map(|p| {
                    Objet::new()
                        .ch("nom", &p.nom)
                        .ch("zip_sha512", &p.zip_sha512.en_hex())
                        .ch("manifeste_sha512", &p.manifeste_sha512.en_hex())
                        .fin()
                }),
            )
            .val("politiques", liste_textes(&self.politiques))
            .val(
                "canon_versions",
                ValeurCanonique::Tableau(
                    self.canon_versions
                        .iter()
                        .map(|v| ValeurCanonique::Entier(i64::from(*v)))
                        .collect(),
                ),
            )
            .val(
                "versions_logicielles",
                liste_textes(&self.versions_logicielles),
            )
            .ch("version_archiveur", &self.version_archiveur)
            .opt_val(
                "justification_conformite",
                self.justification_conformite.as_ref().map(|j| {
                    Objet::new()
                        .ch("type", &j.type_justification)
                        .ch("organisme", &j.organisme)
                        .ch("reference", &j.reference)
                        .fin()
                }),
            )
            .val(
                "racines_attendues",
                Objet::new()
                    .val("pq", liste_hex(&self.racines_pq))
                    .val("cl", liste_hex(&self.racines_cl))
                    .fin(),
            )
            .ch("genere_le", &self.genere_le.en_rfc3339())
            .ch("retain_until", &self.retain_until.en_texte())
            .bool("ecole", self.ecole)
            .fin()
    }

    /// Octets canoniques JCS de \`manifeste.json\` (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurArchive> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un manifeste (strict, schéma fermé). Ne valide pas : appeler
    /// [\`ManifesteArchiveV1::valider\`].
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "manifeste")?;
        if c.chaine("format")? != FORMAT {
            return Err(invalide("format", "FR-TILO-ARCHIVE attendu"));
        }
        if c.entier("format_version")? != FORMAT_VERSION {
            return Err(invalide("format_version", "version non prise en charge"));
        }
        if c.chaine("zip_profil")? != ZIP_PROFIL {
            return Err(invalide("zip_profil", "FR-TILO-ZIP/1 attendu"));
        }
        let nature = c.chaine("nature")?;
        let nom = c.chaine("nom")?;
        let mut a = c.objet("assujetti")?;
        let siren = Siren::nouveau(&a.chaine("siren")?)?;
        let raison_sociale = a.chaine("raison_sociale")?;
        let etablissements = a
            .tableau("etablissements")?
            .into_iter()
            .map(|v| {
                let mut e = Champs::depuis(v, "etablissements")?;
                let r = EtablissementArchive {
                    siret: e.chaine("siret")?,
                    etab_id: e.chaine("etab_id")?,
                    adresse: e.chaine("adresse")?,
                };
                e.terminer()?;
                Ok(r)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        a.terminer()?;
        let exercice = lire_periode(c.objet("exercice")?)?;
        let periode_metier = lire_periode(c.objet("periode_metier")?)?;
        let mut d = c.objet("demande")?;
        let demande = DemandeArchive {
            source_id: d.source("source_id")?,
            seq: d.seq("seq")?,
            hash: d.empreinte("hash")?,
            operateur: d.chaine_opt("operateur")?,
            declencheur: d.chaine("declencheur")?,
        };
        d.terminer()?;
        let couverture = c
            .tableau("couverture")?
            .into_iter()
            .map(|v| CouvertureArchive::lire(Champs::depuis(v, "couverture")?))
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let merkle_racine_archive = c.empreinte("merkle_racine_archive")?;
        let mut t = c.objet("totaux_controle")?;
        let totaux_par_source = t
            .tableau("par_source")?
            .into_iter()
            .map(|v| TotauxSource::lire(Champs::depuis(v, "par_source")?))
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let mut ta = t.objet("assujetti")?;
        let periode_ttc = ta.entier("periode_ttc")?;
        let perpetuel_fin_ttc = ta.entier("perpetuel_fin_ttc")?;
        ta.terminer()?;
        t.terminer()?;
        let fichiers = c
            .tableau("fichiers")?
            .into_iter()
            .map(|v| {
                let mut f = Champs::depuis(v, "fichiers")?;
                let chemin = f.chaine("chemin")?;
                let taille = f.naturel("taille")?;
                if f.chaine("hash_alg")? != HASH_ALG {
                    return Err(invalide("hash_alg", "SHA-512 attendu (ADR 0001)"));
                }
                let r = FichierArchive {
                    chemin,
                    taille,
                    empreinte: f.empreinte("empreinte")?,
                    lignes: f.naturel_opt("lignes")?,
                };
                f.terminer()?;
                Ok(r)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let archive_precedente = match c.objet_opt("archive_precedente")? {
            None => None,
            Some(mut p) => {
                let r = ArchivePrecedente {
                    nom: p.chaine("nom")?,
                    zip_sha512: p.empreinte("zip_sha512")?,
                    manifeste_sha512: p.empreinte("manifeste_sha512")?,
                };
                p.terminer()?;
                Some(r)
            }
        };
        let politiques = lire_textes(c.tableau("politiques")?, "politiques")?;
        let canon_versions = c
            .tableau("canon_versions")?
            .into_iter()
            .map(|v| {
                v.en_entier()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| invalide("canon_versions", "entier attendu"))
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let versions_logicielles =
            lire_textes(c.tableau("versions_logicielles")?, "versions_logicielles")?;
        let version_archiveur = c.chaine("version_archiveur")?;
        let justification_conformite = match c.objet_opt("justification_conformite")? {
            None => None,
            Some(mut j) => {
                let r = JustificationConformite {
                    type_justification: j.chaine("type")?,
                    organisme: j.chaine("organisme")?,
                    reference: j.chaine("reference")?,
                };
                j.terminer()?;
                Some(r)
            }
        };
        let mut r = c.objet("racines_attendues")?;
        let racines_pq = lire_hex(r.tableau("pq")?, "racines_attendues.pq")?;
        let racines_cl = lire_hex(r.tableau("cl")?, "racines_attendues.cl")?;
        r.terminer()?;
        let genere_le = c.horodatage("genere_le")?;
        let retain_until = c.date("retain_until")?;
        let ecole = c.booleen("ecole")?;
        c.terminer()?;
        let m = ManifesteArchiveV1 {
            nature,
            nom,
            siren,
            raison_sociale,
            etablissements,
            exercice,
            periode_metier,
            demande,
            couverture,
            merkle_racine_archive,
            totaux_par_source,
            fichiers,
            archive_precedente,
            politiques,
            canon_versions,
            versions_logicielles,
            version_archiveur,
            justification_conformite,
            racines_pq,
            racines_cl,
            genere_le,
            retain_until,
            ecole,
        };
        // Les totaux de l'assujetti sont dérivés : ils doivent égaler Σ des sources.
        let derive = m.en_valeur();
        let attendu = derive
            .en_objet()
            .and_then(|o| o.get("totaux_controle"))
            .and_then(ValeurCanonique::en_objet)
            .and_then(|o| o.get("assujetti"))
            .and_then(ValeurCanonique::en_objet)
            .map(|o| {
                (
                    o.get("periode_ttc").and_then(ValeurCanonique::en_entier),
                    o.get("perpetuel_fin_ttc")
                        .and_then(ValeurCanonique::en_entier),
                )
            });
        if attendu != Some((Some(periode_ttc), Some(perpetuel_fin_ttc))) {
            return Err(invalide(
                "totaux_controle.assujetti",
                "≠ Σ des totaux par source",
            ));
        }
        Ok(m)
    }
}

// ---------------------------------------------------------------- enregistrement ARCHIVE

/// Empreinte d'une signature du sceau (\`signatures_sceau\`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureSceau {
    /// Identifiant d'algorithme (257 ML-DSA-87, 513 ECDSA P-384).
    pub alg_id: u16,
    /// Identifiant de clé.
    pub key_id: String,
    /// SHA-512 de la valeur de signature.
    pub valeur_sha512: Empreinte512,
}

/// Résumé de couverture d'une source dans l'enregistrement \`ARCHIVE\`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouvertureResumee {
    /// Source.
    pub source_id: SourceId,
    /// Première position.
    pub seq_debut: Seq,
    /// Dernière position.
    pub seq_fin: Seq,
    /// Hash de sortie.
    pub hash_sortie: Empreinte512,
}

/// Canon \`ARCHIVE\` (AR § 9.5), scellé dans la chaîne \`SRV-A\`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveCanonV1 {
    /// Mode (école ⇔ formation).
    pub mode: Mode,
    /// Nom du ZIP.
    pub nom: String,
    /// Nature.
    pub nature: String,
    /// Exercice.
    pub exercice: (DateMetier, DateMetier),
    /// Période métier.
    pub periode_metier: (DateMetier, DateMetier),
    /// Couverture résumée, triée par source.
    pub couverture: Vec<CouvertureResumee>,
    /// SHA-512 du ZIP.
    pub zip_sha512: Empreinte512,
    /// Taille du ZIP.
    pub zip_taille: u64,
    /// SHA-512 du manifeste.
    pub manifeste_sha512: Empreinte512,
    /// Racine de Merkle de l'archive.
    pub merkle_racine_archive: Empreinte512,
    /// Signatures du sceau (ML-DSA-87 **et** ECDSA P-384, ADR 0001).
    pub signatures_sceau: Vec<SignatureSceau>,
    /// SHA-512 des jetons RFC 3161 (DER).
    pub jetons_tsa: Vec<Empreinte512>,
    /// Fin de rétention.
    pub retain_until: DateMetier,
    /// Destinations prévues (codes).
    pub destinations: Vec<String>,
    /// Version de l'archiveur.
    pub version_archiveur: String,
    /// Archive précédente de la série.
    pub archive_precedente: Option<ArchivePrecedente>,
    /// Instant d'émission.
    pub horodatage: Horodatage,
}

impl ArchiveCanonV1 {
    /// Résume un manifeste validé avec les éléments du sceau externe.
    pub fn depuis_manifeste(
        manifeste: &ManifesteArchiveV1,
        manifeste_octets: &[u8],
        zip: (Empreinte512, u64),
        signatures_sceau: Vec<SignatureSceau>,
        jetons_tsa: Vec<Empreinte512>,
        destinations: Vec<String>,
        horodatage: Horodatage,
    ) -> Result<Self, ErreurArchive> {
        manifeste.valider()?;
        exiger(
            ManifesteArchiveV1::depuis_canon(manifeste_octets).as_ref() == Ok(manifeste),
            "AR-9.2",
            "octets du manifeste ≠ manifeste",
        )?;
        let a = ArchiveCanonV1 {
            mode: manifeste.mode(),
            nom: manifeste.nom.clone(),
            nature: manifeste.nature.clone(),
            exercice: manifeste.exercice,
            periode_metier: manifeste.periode_metier,
            couverture: manifeste
                .couverture
                .iter()
                .map(|c| CouvertureResumee {
                    source_id: c.source_id.clone(),
                    seq_debut: c.seq_debut,
                    seq_fin: c.seq_fin,
                    hash_sortie: c.hash_sortie,
                })
                .collect(),
            zip_sha512: zip.0,
            zip_taille: zip.1,
            manifeste_sha512: crate::hachage::sha512(manifeste_octets),
            merkle_racine_archive: manifeste.merkle_racine_archive,
            signatures_sceau,
            jetons_tsa,
            retain_until: manifeste.retain_until,
            destinations,
            version_archiveur: manifeste.version_archiveur.clone(),
            archive_precedente: manifeste.archive_precedente.clone(),
            horodatage,
        };
        a.valider()?;
        Ok(a)
    }

    /// Contrôles de forme.
    pub fn valider(&self) -> Result<(), ErreurArchive> {
        exiger(nature_valide(&self.nature), "AR-4.1", "nature invalide")?;
        exiger(
            self.nom.ends_with(".zip") && self.nom.bytes().all(|b| b.is_ascii_graphic()),
            "AR-6.1",
            "nom",
        )?;
        exiger(
            !self.couverture.is_empty()
                && strictement_croissant(self.couverture.iter().map(|c| c.source_id.as_str()))
                && self
                    .couverture
                    .iter()
                    .all(|c| c.seq_debut <= c.seq_fin && c.source_id.mode() == self.mode),
            "AR-4.2",
            "couverture",
        )?;
        let pq = self.signatures_sceau.iter().any(|s| s.alg_id == 257);
        let cl = self.signatures_sceau.iter().any(|s| s.alg_id == 513);
        exiger(
            pq && cl
                && self
                    .signatures_sceau
                    .iter()
                    .all(|s| matches!(s.alg_id, 257 | 513) && texte_valide(&s.key_id, 128)),
            "ADR-0001",
            "sceau : ML-DSA-87 et ECDSA P-384 requis, aucun autre algorithme",
        )?;
        exiger(
            !self.jetons_tsa.is_empty(),
            "AR-9.4",
            "aucune archive sans jeton d'horodatage",
        )?;
        exiger(
            self.destinations.iter().all(|d| code_valide(d))
                && texte_valide(&self.version_archiveur, 200),
            "AR-9.5",
            "destinations ou version de l'archiveur",
        )
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("t", TypeEnr::ARCHIVE.as_str())
            .ent("v", i64::from(CANON_V))
            .ch("mode", self.mode.code())
            .ch("nom", &self.nom)
            .ch("nature", &self.nature)
            .val("exercice", valeur_periode(self.exercice))
            .val("periode_metier", valeur_periode(self.periode_metier))
            .val(
                "couverture",
                ValeurCanonique::Tableau(
                    self.couverture
                        .iter()
                        .map(|c| {
                            Objet::new()
                                .ch("source_id", c.source_id.as_str())
                                .val("seq_debut", entier_u64(c.seq_debut.get()))
                                .val("seq_fin", entier_u64(c.seq_fin.get()))
                                .ch("hash_sortie", &c.hash_sortie.en_hex())
                                .fin()
                        })
                        .collect(),
                ),
            )
            .ch("zip_sha512", &self.zip_sha512.en_hex())
            .val("zip_taille", entier_u64(self.zip_taille))
            .ch("manifeste_sha512", &self.manifeste_sha512.en_hex())
            .ch(
                "merkle_racine_archive",
                &self.merkle_racine_archive.en_hex(),
            )
            .val(
                "signatures_sceau",
                ValeurCanonique::Tableau(
                    self.signatures_sceau
                        .iter()
                        .map(|s| {
                            Objet::new()
                                .ent("alg_id", i64::from(s.alg_id))
                                .ch("key_id", &s.key_id)
                                .ch("valeur_sha512", &s.valeur_sha512.en_hex())
                                .fin()
                        })
                        .collect(),
                ),
            )
            .val("jetons_tsa", liste_hex(&self.jetons_tsa))
            .ch("retain_until", &self.retain_until.en_texte())
            .val("destinations", liste_textes(&self.destinations))
            .ch("version_archiveur", &self.version_archiveur)
            .opt_val(
                "archive_precedente",
                self.archive_precedente.as_ref().map(|p| {
                    Objet::new()
                        .ch("nom", &p.nom)
                        .ch("zip_sha512", &p.zip_sha512.en_hex())
                        .ch("manifeste_sha512", &p.manifeste_sha512.en_hex())
                        .fin()
                }),
            )
            .ch("horodatage", &self.horodatage.en_rfc3339())
            .fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurArchive> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon \`ARCHIVE\` (strict). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "archive")?;
        if c.chaine("t")? != TypeEnr::ARCHIVE.as_str() {
            return Err(invalide("t", "ARCHIVE attendu"));
        }
        if c.entier("v")? != i64::from(CANON_V) {
            return Err(invalide("v", "version de canon non prise en charge"));
        }
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or_else(|| invalide("mode", mode_texte))?;
        let nom = c.chaine("nom")?;
        let nature = c.chaine("nature")?;
        let exercice = lire_periode(c.objet("exercice")?)?;
        let periode_metier = lire_periode(c.objet("periode_metier")?)?;
        let couverture = c
            .tableau("couverture")?
            .into_iter()
            .map(|v| {
                let mut x = Champs::depuis(v, "couverture")?;
                let r = CouvertureResumee {
                    source_id: x.source("source_id")?,
                    seq_debut: x.seq("seq_debut")?,
                    seq_fin: x.seq("seq_fin")?,
                    hash_sortie: x.empreinte("hash_sortie")?,
                };
                x.terminer()?;
                Ok(r)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let zip_sha512 = c.empreinte("zip_sha512")?;
        let zip_taille = c.naturel("zip_taille")?;
        let manifeste_sha512 = c.empreinte("manifeste_sha512")?;
        let merkle_racine_archive = c.empreinte("merkle_racine_archive")?;
        let signatures_sceau = c
            .tableau("signatures_sceau")?
            .into_iter()
            .map(|v| {
                let mut x = Champs::depuis(v, "signatures_sceau")?;
                let r = SignatureSceau {
                    alg_id: x.naturel("alg_id")?,
                    key_id: x.chaine("key_id")?,
                    valeur_sha512: x.empreinte("valeur_sha512")?,
                };
                x.terminer()?;
                Ok(r)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let jetons_tsa = lire_hex(c.tableau("jetons_tsa")?, "jetons_tsa")?;
        let retain_until = c.date("retain_until")?;
        let destinations = lire_textes(c.tableau("destinations")?, "destinations")?;
        let version_archiveur = c.chaine("version_archiveur")?;
        let archive_precedente = match c.objet_opt("archive_precedente")? {
            None => None,
            Some(mut p) => {
                let r = ArchivePrecedente {
                    nom: p.chaine("nom")?,
                    zip_sha512: p.empreinte("zip_sha512")?,
                    manifeste_sha512: p.empreinte("manifeste_sha512")?,
                };
                p.terminer()?;
                Some(r)
            }
        };
        let horodatage = c.horodatage("horodatage")?;
        c.terminer()?;
        Ok(ArchiveCanonV1 {
            mode,
            nom,
            nature,
            exercice,
            periode_metier,
            couverture,
            zip_sha512,
            zip_taille,
            manifeste_sha512,
            merkle_racine_archive,
            signatures_sceau,
            jetons_tsa,
            retain_until,
            destinations,
            version_archiveur,
            archive_precedente,
            horodatage,
        })
    }

    /// Valide et scelle dans la chaîne \`SRV-A\` (scellement de service). Ne modifie pas l'état.
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurArchive> {
        exiger(
            etat.source_id().nature() == NatureSource::ServeurAssujetti,
            "AR-9.5",
            "l'enregistrement ARCHIVE appartient à la chaîne SRV-A",
        )?;
        let canon = self.canoniser()?;
        Ok(etat.sceller(TypeEnr::ARCHIVE, canon, politique, signataires)?)
    }
}
