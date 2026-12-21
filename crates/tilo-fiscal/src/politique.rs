// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Politiques de scellement et de vérification versionnées (MS § 4.5, ADR 0001 règle 2).
//!
//! Chaque enregistrement déclare `politique_id` dans son en-tête haché : pas de rétrogradation
//! possible par retrait d'une signature. Une politique a un **rang** : pour une source, le rang
//! ne décroît jamais (monotonie, MS § 4.5 règle 2).

use std::collections::BTreeMap;

use crate::canon::CANON_V;
use crate::hachage::AlgoHachage;
use crate::numerotation::PolitiqueId;
use crate::signature::AlgId;

/// Erreurs de construction d'une politique ou du registre.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurPolitique {
    /// Liste vide.
    #[error("la politique {politique} doit exiger au moins un algorithme de signature")]
    AucunAlgorithmeExige {
        /// Politique.
        politique: String,
    },
    /// Aucun algorithme post-quantique exigé : interdit par l'ADR 0001.
    #[error(
        "la politique {politique} n'exige aucun algorithme post-quantique (ADR 0001 : un algorithme classique n'est jamais utilisé seul)"
    )]
    ClassiqueSeul {
        /// Politique.
        politique: String,
    },
    /// Algorithme non pris en charge.
    #[error("la politique {politique} cite un algorithme non pris en charge : {alg}")]
    AlgorithmeInconnu {
        /// Politique.
        politique: String,
        /// Algorithme.
        alg: AlgId,
    },
    /// Algorithme exigé mais non accepté.
    #[error("la politique {politique} exige {alg} sans l'accepter")]
    ExigeNonAccepte {
        /// Politique.
        politique: String,
        /// Algorithme.
        alg: AlgId,
    },
    /// Algorithme de hachage ou version de canon non pris en charge.
    #[error("la politique {politique} cite un hachage ou une version de canon non pris en charge")]
    ParametreInconnu {
        /// Politique.
        politique: String,
    },
    /// Identifiant ou rang déjà enregistré.
    #[error("politique {politique} : identifiant ou rang déjà présent dans le registre")]
    Doublon {
        /// Politique.
        politique: String,
    },
}

/// Politique de scellement et de vérification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolitiqueVerification {
    id: PolitiqueId,
    rang: u32,
    hash_algs: Vec<AlgoHachage>,
    canon_versions: Vec<u16>,
    algs_obligatoires: Vec<AlgId>,
    algs_acceptes: Vec<AlgId>,
    ecole: bool,
    tolerance_horloge_ms: u32,
}

impl PolitiqueVerification {
    /// Construit et valide une politique.
    #[allow(clippy::too_many_arguments)]
    pub fn nouvelle(
        id: PolitiqueId,
        rang: u32,
        hash_algs: Vec<AlgoHachage>,
        canon_versions: Vec<u16>,
        algs_obligatoires: Vec<AlgId>,
        algs_acceptes: Vec<AlgId>,
        ecole: bool,
        tolerance_horloge_ms: u32,
    ) -> Result<Self, ErreurPolitique> {
        let nom = id.as_str().to_owned();
        if algs_obligatoires.is_empty() {
            return Err(ErreurPolitique::AucunAlgorithmeExige { politique: nom });
        }
        if let Some(alg) = algs_acceptes.iter().find(|a| !a.est_pris_en_charge()) {
            return Err(ErreurPolitique::AlgorithmeInconnu {
                politique: nom,
                alg: *alg,
            });
        }
        if let Some(alg) = algs_obligatoires
            .iter()
            .find(|a| !algs_acceptes.contains(a))
        {
            return Err(ErreurPolitique::ExigeNonAccepte {
                politique: nom,
                alg: *alg,
            });
        }
        // ADR 0001 : la résistance au quantique est obligatoire.
        if !algs_obligatoires.iter().any(|a| a.est_post_quantique()) {
            return Err(ErreurPolitique::ClassiqueSeul { politique: nom });
        }
        if hash_algs.is_empty()
            || canon_versions.is_empty()
            || hash_algs.iter().any(|h| !h.est_pris_en_charge())
            || canon_versions.iter().any(|v| *v != CANON_V)
        {
            return Err(ErreurPolitique::ParametreInconnu { politique: nom });
        }
        Ok(PolitiqueVerification {
            id,
            rang,
            hash_algs,
            canon_versions,
            algs_obligatoires,
            algs_acceptes,
            ecole,
            tolerance_horloge_ms,
        })
    }

    fn double_signature(id: &'static str, rang: u32, ecole: bool) -> Self {
        PolitiqueVerification {
            id: PolitiqueId(id.into()),
            rang,
            hash_algs: vec![AlgoHachage::SHA512],
            canon_versions: vec![CANON_V],
            algs_obligatoires: vec![AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384],
            algs_acceptes: vec![AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384],
            ecole,
            tolerance_horloge_ms: 120_000,
        }
    }

    /// `POL-FR-2027-1` : ML-DSA-87 **et** ECDSA P-384 obligatoires, SHA-512, `canon_v = 1`,
    /// tolérance d'horloge 120 s (exemple de MS § 4.5 ; hypothèse tant qu'aucune politique
    /// n'est publiée).
    #[must_use]
    pub fn pol_fr_2027_1() -> Self {
        Self::double_signature("POL-FR-2027-1", 1, false)
    }

    /// Politique du mode formation, mêmes exigences, `ecole = true` (hypothèse : identifiant
    /// `POL-FR-ECOLE-2027-1`).
    #[must_use]
    pub fn pol_fr_ecole_2027_1() -> Self {
        Self::double_signature("POL-FR-ECOLE-2027-1", 1, true)
    }

    /// Identifiant.
    #[must_use]
    pub fn id(&self) -> &PolitiqueId {
        &self.id
    }

    /// Rang (ordre de publication).
    #[must_use]
    pub const fn rang(&self) -> u32 {
        self.rang
    }

    /// Algorithmes de signature exigés (tous doivent être présents et valides).
    #[must_use]
    pub fn algs_obligatoires(&self) -> &[AlgId] {
        &self.algs_obligatoires
    }

    /// Vrai si l'algorithme est exigé.
    #[must_use]
    pub fn exige(&self, alg: AlgId) -> bool {
        self.algs_obligatoires.contains(&alg)
    }

    /// Vrai si l'algorithme est accepté.
    #[must_use]
    pub fn accepte(&self, alg: AlgId) -> bool {
        self.algs_acceptes.contains(&alg)
    }

    /// Vrai si l'algorithme de hachage est admis.
    #[must_use]
    pub fn admet_hash(&self, alg: AlgoHachage) -> bool {
        self.hash_algs.contains(&alg)
    }

    /// Vrai si la version de canon est admise.
    #[must_use]
    pub fn admet_canon(&self, version: u16) -> bool {
        self.canon_versions.contains(&version)
    }

    /// Politique réservée au mode formation.
    #[must_use]
    pub const fn ecole(&self) -> bool {
        self.ecole
    }

    /// Tolérance de recul d'horloge entre deux événements (INV-INALT-09).
    #[must_use]
    pub const fn tolerance_horloge_ms(&self) -> u32 {
        self.tolerance_horloge_ms
    }
}

/// Registre des politiques connues du vérificateur.
#[derive(Clone, Debug, Default)]
pub struct RegistrePolitiques {
    politiques: BTreeMap<PolitiqueId, PolitiqueVerification>,
}

impl RegistrePolitiques {
    /// Registre vide.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registre contenant les politiques par défaut (réelle et formation).
    #[must_use]
    pub fn par_defaut() -> Self {
        let mut politiques = BTreeMap::new();
        for p in [
            PolitiqueVerification::pol_fr_2027_1(),
            PolitiqueVerification::pol_fr_ecole_2027_1(),
        ] {
            politiques.insert(p.id.clone(), p);
        }
        RegistrePolitiques { politiques }
    }

    /// Ajoute une politique ; refuse un identifiant déjà présent.
    pub fn ajouter(&mut self, politique: PolitiqueVerification) -> Result<(), ErreurPolitique> {
        if self.politiques.contains_key(&politique.id) {
            return Err(ErreurPolitique::Doublon {
                politique: politique.id.as_str().to_owned(),
            });
        }
        self.politiques.insert(politique.id.clone(), politique);
        Ok(())
    }

    /// Politique d'identifiant donné.
    #[must_use]
    pub fn obtenir(&self, id: &PolitiqueId) -> Option<&PolitiqueVerification> {
        self.politiques.get(id)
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

    fn id(t: &str) -> PolitiqueId {
        PolitiqueId::nouveau(t).unwrap()
    }

    #[test]
    fn politiques_par_defaut_valides() {
        for p in [
            PolitiqueVerification::pol_fr_2027_1(),
            PolitiqueVerification::pol_fr_ecole_2027_1(),
        ] {
            let revalidee = PolitiqueVerification::nouvelle(
                p.id.clone(),
                p.rang,
                p.hash_algs.clone(),
                p.canon_versions.clone(),
                p.algs_obligatoires.clone(),
                p.algs_acceptes.clone(),
                p.ecole,
                p.tolerance_horloge_ms,
            )
            .unwrap();
            assert_eq!(revalidee, p);
            assert!(p.exige(AlgId::ML_DSA_87) && p.exige(AlgId::ECDSA_P384_SHA384));
        }
    }

    #[test]
    fn classique_seul_refuse() {
        let r = PolitiqueVerification::nouvelle(
            id("POL-X"),
            2,
            vec![AlgoHachage::SHA512],
            vec![1],
            vec![AlgId::ECDSA_P384_SHA384],
            vec![AlgId::ECDSA_P384_SHA384],
            false,
            0,
        );
        assert!(matches!(r, Err(ErreurPolitique::ClassiqueSeul { .. })));
    }

    #[test]
    fn parametres_inconnus_refuses() {
        let base = |h: Vec<AlgoHachage>, a: Vec<AlgId>| {
            PolitiqueVerification::nouvelle(
                id("POL-X"),
                2,
                h,
                vec![1],
                vec![AlgId::ML_DSA_87],
                a,
                false,
                0,
            )
        };
        assert!(base(vec![AlgoHachage::depuis_code(2)], vec![AlgId::ML_DSA_87]).is_err());
        assert!(
            base(
                vec![AlgoHachage::SHA512],
                vec![AlgId::ML_DSA_87, AlgId::depuis_code(0x0301)]
            )
            .is_err()
        );
        assert!(base(vec![AlgoHachage::SHA512], vec![AlgId::ECDSA_P384_SHA384]).is_err());
        // Politique 2031 prévisionnelle : ML-DSA-87 seul obligatoire, P-384 facultatif.
        assert!(
            base(
                vec![AlgoHachage::SHA512],
                vec![AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384]
            )
            .is_ok()
        );
    }

    #[test]
    fn registre_refuse_doublon() {
        let mut r = RegistrePolitiques::par_defaut();
        assert!(r.ajouter(PolitiqueVerification::pol_fr_2027_1()).is_err());
        assert!(r.obtenir(&id("POL-FR-2027-1")).is_some());
    }
}
