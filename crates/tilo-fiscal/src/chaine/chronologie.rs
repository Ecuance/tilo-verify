// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Chronologie d'une chaîne : les horodatages ne reculent pas (INV-INALT-09, TECH-HORO-01).
//!
//! Règle unique, partagée par le poste (refus d'écriture), le serveur (refus d'ingestion) et
//! `tilo-verify` (anomalie `HORODATAGE_RECULE`) : l'horodatage porté par le canon d'un
//! enregistrement n'est jamais antérieur de plus de `tolerance_ms` (tolérance d'horloge de la
//! politique) à celui de l'enregistrement **précédent de la même source** qui en porte un, tous
//! types confondus. Seul un `HEURE_CORRIGEE` (correction confirmée par un responsable, INA
//! § 6.4.6) peut reculer ; il devient alors la nouvelle référence.
//!
//! Fonctions **pures** : aucune horloge lue ici, aucune date corrigée ni réécrite (CLAUDE.md
//! règle 1) ; l'appelant refuse l'écriture ou rapporte l'anomalie.

use super::{Anomalie, EnregistrementScelle, NatureAnomalie};
use crate::canon::{self, ValeurCanonique};
use crate::jet::{CodeJet, EvenementJet};
use crate::numerotation::TypeEnr;
use crate::temps::Horodatage;

/// Écriture refusée : horodatage antérieur au dernier enregistrement de la chaîne au-delà de la
/// tolérance (INV-INALT-09, TECH-HORO-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "horloge reculée de {recul_ms} ms (tolérance {tolerance_ms} ms) : {candidat:?} antérieur au \
     dernier enregistrement de la chaîne ({reference:?})"
)]
pub struct ReculHorloge {
    /// Horodatage du dernier enregistrement de la chaîne.
    pub reference: Horodatage,
    /// Horodatage refusé.
    pub candidat: Horodatage,
    /// Recul constaté (`reference − candidat`, strictement positif).
    pub recul_ms: i64,
    /// Tolérance appliquée.
    pub tolerance_ms: u32,
}

impl ReculHorloge {
    /// Écart signé `candidat − reference` (négatif), forme du champ `ecart_ms` de
    /// `HORLOGE_ANOMALIE`.
    #[must_use]
    pub const fn ecart_ms(&self) -> i64 {
        -self.recul_ms
    }
}

/// Contrôle d'une écriture : `candidat` est admis s'il n'y a pas de référence ou s'il n'est pas
/// antérieur de plus de `tolerance_ms` à `reference`.
pub fn controler_horodatage(
    reference: Option<Horodatage>,
    candidat: Horodatage,
    tolerance_ms: u32,
) -> Result<(), ReculHorloge> {
    let Some(reference) = reference else {
        return Ok(());
    };
    let recul_ms = reference.ms_unix().saturating_sub(candidat.ms_unix());
    if recul_ms > i64::from(tolerance_ms) {
        return Err(ReculHorloge {
            reference,
            candidat,
            recul_ms,
            tolerance_ms,
        });
    }
    Ok(())
}

/// Horodatage porté par le canon d'un enregistrement (champ `horodatage`, RFC 3339 canonique),
/// s'il en a un lisible.
#[must_use]
pub fn horodatage_canon(enregistrement: &EnregistrementScelle) -> Option<Horodatage> {
    let valeur = canon::decoder(&enregistrement.canon).ok()?;
    valeur
        .en_objet()?
        .get("horodatage")
        .and_then(ValeurCanonique::en_chaine)
        .and_then(|h| Horodatage::depuis_rfc3339(h).ok())
}

/// L'enregistrement est-il un `HEURE_CORRIGEE` (seul recul admis) ?
#[must_use]
pub fn est_heure_corrigee(enregistrement: &EnregistrementScelle) -> bool {
    enregistrement.en_tete.type_enr == TypeEnr::JET
        && EvenementJet::depuis_canon(&enregistrement.canon)
            .is_ok_and(|e| e.code == CodeJet::HeureCorrigee)
}

/// Contrôle d'une suite d'enregistrements d'une source : un [`NatureAnomalie::HorodatageRecule`]
/// par enregistrement antérieur de plus de `tolerance_ms` au précédent horodaté (`precedent` :
/// horodatage du dernier enregistrement déjà admis avant la suite, s'il est connu). Les
/// enregistrements sans horodatage lisible sont ignorés (leur canon est contrôlé ailleurs).
#[must_use]
pub fn verifier_chronologie(
    precedent: Option<Horodatage>,
    enregistrements: &[EnregistrementScelle],
    tolerance_ms: u32,
) -> Vec<Anomalie> {
    let mut reference = precedent;
    let mut anomalies = Vec::new();
    for (index, enregistrement) in enregistrements.iter().enumerate() {
        let Some(horodatage) = horodatage_canon(enregistrement) else {
            continue;
        };
        if let Err(recul) = controler_horodatage(reference, horodatage, tolerance_ms)
            && !est_heure_corrigee(enregistrement)
        {
            anomalies.push(Anomalie {
                index,
                seq: Some(enregistrement.en_tete.seq.get()),
                nature: NatureAnomalie::HorodatageRecule {
                    recul_ms: recul.recul_ms,
                },
            });
        }
        reference = Some(horodatage);
    }
    anomalies
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn h(ms: i64) -> Horodatage {
        Horodatage::depuis_ms_unix(ms).unwrap()
    }

    #[test]
    fn premier_enregistrement_toujours_admis() {
        assert_eq!(controler_horodatage(None, h(0), 0), Ok(()));
    }

    #[test]
    fn tolerance_incluse_au_dela_refuse() {
        let t = 1_800_000_000_000;
        assert_eq!(
            controler_horodatage(Some(h(t)), h(t - 120_000), 120_000),
            Ok(())
        );
        let e = controler_horodatage(Some(h(t)), h(t - 120_001), 120_000).unwrap_err();
        assert_eq!(e.recul_ms, 120_001);
        assert_eq!(e.ecart_ms(), -120_001);
        assert_eq!(e.reference, h(t));
        assert_eq!(e.candidat, h(t - 120_001));
        // Avance (même d'un an) : jamais refusée ici (dérive en avance : D-CLO-07).
        assert_eq!(
            controler_horodatage(Some(h(t)), h(t + 31_536_000_000), 0),
            Ok(())
        );
    }

    proptest! {
        /// INV-INALT-09 : sur une suite d'horodatages aléatoires soumis par une horloge
        /// quelconque, toute écriture admise est postérieure au dernier admis moins la
        /// tolérance ; à tolérance nulle, la suite admise est non décroissante. Une écriture
        /// refusée ne déplace jamais la référence (aucune correction de date).
        #[test]
        fn jamais_d_ecriture_anterieure_admise(
            suite in prop::collection::vec(0i64..4_000_000_000_000, 1..60),
            tolerance in prop_oneof![Just(0u32), 0u32..300_000],
        ) {
            let mut reference: Option<Horodatage> = None;
            let mut admis: Vec<i64> = Vec::new();
            for ms in suite {
                match controler_horodatage(reference, h(ms), tolerance) {
                    Ok(()) => {
                        if let Some(r) = reference {
                            prop_assert!(ms >= r.ms_unix() - i64::from(tolerance));
                        }
                        reference = Some(h(ms));
                        admis.push(ms);
                    }
                    Err(e) => {
                        prop_assert_eq!(Some(e.reference), reference);
                        prop_assert!(e.recul_ms > i64::from(tolerance));
                        prop_assert_eq!(e.candidat, h(ms));
                    }
                }
            }
            if tolerance == 0 {
                prop_assert!(admis.windows(2).all(|w| w[0] <= w[1]));
            }
        }
    }
}
