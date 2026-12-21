// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Recalcul normatif d'une clôture (INV-CLO-01 à 13, CL § 7) : même code avant scellement, à
//! l'ingestion et dans `tilo-verify` (y compris sur archive, sans base). Toute violation est
//! rapportée avec son identifiant d'invariant, **sans aucune correction automatique**.

use crate::chaine::EnregistrementScelle;
use crate::merkle;
use crate::numerotation::TypeEnr;
use crate::schema::somme;
use crate::session::{EspecesCloture, SuiviEspeces};
use crate::ticket::{Montants, TicketCanonV1};

use super::{Agregats, ClotureScellee, CumulsADate, Niveau, Perimetre, Perpetuel, agreger};

/// Incohérence détectée lors du recalcul d'une clôture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncoherenceCloture {
    /// Invariant violé (`INV-CLO-*`, `INV-04`…).
    pub invariant: &'static str,
    /// Détail lisible.
    pub detail: String,
}

fn ecart(sortie: &mut Vec<IncoherenceCloture>, invariant: &'static str, detail: impl Into<String>) {
    sortie.push(IncoherenceCloture {
        invariant,
        detail: detail.into(),
    });
}

/// Cohérences internes des agrégats (INV-CLO-05, INV-CLO-06).
pub(crate) fn coherence_agregats(a: &Agregats) -> Vec<IncoherenceCloture> {
    let mut sortie = Vec::new();
    if !a.ca.est_coherent() {
        ecart(&mut sortie, "INV-CLO-05", "ca : ttc ≠ ht + tva");
    }
    let tva = a.tva.values().try_fold(Montants::ZERO, |acc, v| {
        acc.plus(&Montants {
            ht: v.base_ht,
            tva: v.tva,
            ttc: v.ttc,
        })
    });
    if tva.as_ref() != Ok(&a.ca) {
        ecart(&mut sortie, "INV-CLO-05", "Σ tva[] ≠ ca");
    }
    let natures = a
        .natures
        .values()
        .try_fold(Montants::ZERO, |acc, n| acc.plus(&n.montants));
    if natures.as_ref() != Ok(&a.ca) {
        ecart(&mut sortie, "INV-CLO-05", "Σ natures[] ≠ ca");
    }
    let net = a
        .reglements
        .values()
        .try_fold(0i64, |acc, m| somme(acc, m.net));
    if net != Ok(a.ca.ttc) {
        ecart(&mut sortie, "INV-CLO-06", "Σ reglements[].net ≠ ca.ttc");
    }
    if a.reglements
        .values()
        .any(|m| m.encaisse.checked_sub(m.rendu) != Some(m.net))
    {
        ecart(&mut sortie, "INV-CLO-06", "net ≠ encaisse − rendu");
    }
    sortie
}

/// Contrôles communs à tous les niveaux : cohérences, perpétuel, cumuls, chaîne des clôtures, mode.
fn controles_communs(
    c: &ClotureScellee,
    attendus: &Agregats,
    precedente: Option<&ClotureScellee>,
    sortie: &mut Vec<IncoherenceCloture>,
) {
    let z = &c.cloture;
    // INV-CLO-13 : mode = mode de la source, cible = source de la chaîne.
    if z.mode != c.reference.source_id.mode()
        || z.cible.source_id.as_ref() != Some(&c.reference.source_id)
        || z.perimetre != Perimetre::Source
    {
        ecart(sortie, "INV-CLO-13", "mode, cible ou périmètre incohérents");
    }
    if let Err(e) = z.valider() {
        ecart(sortie, "CL-8.2", e.to_string());
    }
    // INV-CLO-01 / INV-CLO-07 : agrégats stockés = recalculés.
    if let Some(champ) = z.agregats.premiere_difference(attendus) {
        let invariant = if z.niveau == Niveau::J {
            "INV-CLO-01"
        } else {
            "INV-CLO-07"
        };
        ecart(
            sortie,
            invariant,
            format!("agrégats recalculés différents (champ {champ})"),
        );
    }
    sortie.extend(coherence_agregats(&z.agregats));
    if z.gt_periode != attendus.ca {
        ecart(sortie, "LEG-CLOT-02", "gt_periode ≠ CA recalculé");
    }
    // INV-CLO-11 : chaîne des clôtures du même niveau.
    match precedente {
        None => {
            if z.precedente.is_some() || z.numero_niveau != 1 {
                ecart(sortie, "INV-CLO-11", "première clôture du niveau attendue");
            }
        }
        Some(p) => {
            if p.cloture.niveau != z.niveau
                || z.precedente.as_ref() != Some(&p.comme_precedente())
                || p.cloture.numero_niveau.checked_add(1) != Some(z.numero_niveau)
                || p.cloture.date_fin >= z.date_debut
                || p.reference.source_id != c.reference.source_id
                || p.reference.seq >= c.reference.seq
            {
                ecart(sortie, "INV-CLO-11", "référence à la clôture précédente");
            }
            if p.cloture.perpetuel.mise_en_service != z.perpetuel.mise_en_service {
                ecart(sortie, "INV-CLO-04", "date de mise en service modifiée");
            }
        }
    }
    // INV-CLO-04 : perpétuel(C_k) = perpétuel(C_{k−1}) + GT(C_k) ; jamais de remise à zéro.
    let depart = precedente.map_or_else(
        || Perpetuel::initial(z.perpetuel.mise_en_service),
        |p| p.cloture.perpetuel.clone(),
    );
    match depart.avancer(attendus) {
        Ok(p) if p == z.perpetuel => {}
        Ok(_) => ecart(sortie, "INV-CLO-04", "perpétuel ≠ précédent + période"),
        Err(e) => ecart(sortie, "INV-CLO-04", e.to_string()),
    }
    // INV-CLO-10 : cumuls à date.
    match CumulsADate::calculer(
        z.niveau,
        z.date_fin,
        &z.exercice,
        precedente.map(|p| &p.cloture),
        &attendus.ca,
    ) {
        Ok(c) if c == z.cumuls_a_date => {}
        Ok(_) => ecart(sortie, "INV-CLO-10", "cumuls à date"),
        Err(e) => ecart(sortie, "INV-CLO-10", e.to_string()),
    }
}

/// Recalcule un Z de source à partir des enregistrements scellés de sa couverture
/// (dans l'ordre des `seq`) et de la clôture J précédente de la même source. La couverture est
/// l'intervalle contigu qui suit le Z précédent ; elle peut contenir des clôtures M / A (et leurs
/// miroirs JET) émises après ce Z, jamais un autre Z (INV-CLO-02, CL § 6.3).
#[must_use]
pub fn verifier_z(
    z: &ClotureScellee,
    couverts: &[EnregistrementScelle],
    precedente: Option<&ClotureScellee>,
) -> Vec<IncoherenceCloture> {
    let mut sortie = Vec::new();
    let c = &z.cloture;
    if c.niveau != Niveau::J {
        ecart(&mut sortie, "CL-8.2", "un Z est de niveau J");
        return sortie;
    }
    let Some(cov) = &c.couverture else {
        ecart(&mut sortie, "INV-CLO-02", "couverture absente");
        return sortie;
    };
    // INV-CLO-02 / INV-CLO-03 : couverture contiguë, hash de fin, plages, Merkle.
    match super::Couverture::depuis_enregistrements(couverts) {
        Err(e) => ecart(&mut sortie, "INV-CLO-02", e.to_string()),
        Ok(recalc) => {
            if recalc.seq_debut != cov.seq_debut
                || recalc.seq_fin != cov.seq_fin
                || recalc.nb_enregistrements != cov.nb_enregistrements
            {
                ecart(&mut sortie, "INV-CLO-02", "intervalle couvert différent");
            }
            if recalc.prev_hash_debut != cov.prev_hash_debut || recalc.hash_fin != cov.hash_fin {
                ecart(&mut sortie, "INV-CLO-03", "prev_hash_debut ou hash_fin");
            }
            if recalc.plages != cov.plages {
                ecart(&mut sortie, "INV-CLO-03", "plages num_doc");
            }
            if recalc.merkle_racine != cov.merkle_racine {
                ecart(&mut sortie, "INV-CLO-03", "racine de Merkle");
            }
        }
    }
    if cov.seq_fin.succ().ok() != Some(z.reference.seq) {
        ecart(&mut sortie, "INV-CLO-02", "seq_fin ≠ seq(Z) − 1");
    }
    if precedente.is_some_and(|p| cov.seq_debut <= p.reference.seq) {
        ecart(
            &mut sortie,
            "INV-CLO-02",
            "chevauchement avec le Z précédent",
        );
    }
    // INV-CLO-14 : sessions et espèces recalculées (une seule session ouverte, mouvements et
    // fermetures rattachés à la session ouverte, attendus stockés = recalculés, rubrique du Z).
    let mut suivi = SuiviEspeces::nouveau();
    let mut suivi_ok = true;
    for e in couverts {
        if let Err(err) = suivi.observer(e) {
            ecart(
                &mut sortie,
                "INV-CLO-14",
                format!("seq {} : {err}", e.en_tete.seq),
            );
            suivi_ok = false;
            break;
        }
    }
    if suivi_ok {
        match suivi.terminer() {
            Err(err) => ecart(&mut sortie, "INV-CLO-14", err.to_string()),
            Ok((especes, sessions)) => {
                if especes != c.especes {
                    ecart(
                        &mut sortie,
                        "INV-CLO-14",
                        "rubrique espèces recalculée différente",
                    );
                }
                if sessions != c.sessions {
                    ecart(
                        &mut sortie,
                        "INV-CLO-14",
                        "sessions[] recalculées différentes",
                    );
                }
            }
        }
    }
    // INV-CLO-01 : recalcul des agrégats à partir des tickets scellés.
    let mut tickets: Vec<TicketCanonV1> = Vec::new();
    for e in couverts {
        // INV-CLO-02 : les clôtures M / A émises après le Z précédent (cascade immédiate ou
        // clôture différée) appartiennent à l'intervalle du Z suivant (CL § 6.3) ; un Z, jamais.
        if e.en_tete.type_enr == TypeEnr::CLOTURE
            && !ClotureScellee::depuis_enregistrement(e)
                .is_ok_and(|x| matches!(x.cloture.niveau, Niveau::M | Niveau::A))
        {
            ecart(
                &mut sortie,
                "INV-CLO-02",
                "clôture J (ou illisible) à l'intérieur d'une couverture",
            );
        }
        if e.en_tete.type_enr != TypeEnr::TICKET {
            continue;
        }
        match TicketCanonV1::depuis_enregistrement(e) {
            Err(err) => ecart(
                &mut sortie,
                "INV-CLO-01",
                format!("ticket seq {} illisible : {err}", e.en_tete.seq),
            ),
            Ok(t) => {
                if let Err(err) = t.valider() {
                    ecart(
                        &mut sortie,
                        "INV-04",
                        format!("ticket seq {} : {err}", e.en_tete.seq),
                    );
                }
                if t.mode != c.mode {
                    ecart(&mut sortie, "INV-CLO-13", "ticket d'un autre mode");
                }
                if t.date_metier != c.date_debut {
                    ecart(
                        &mut sortie,
                        "INV-CLO-12",
                        format!("ticket seq {} hors de la journée du Z", e.en_tete.seq),
                    );
                }
                tickets.push(t);
            }
        }
    }
    match agreger(c.moteur_v, &tickets) {
        Err(e) => ecart(&mut sortie, "INV-CLO-01", e.to_string()),
        Ok(attendus) => controles_communs(z, &attendus, precedente, &mut sortie),
    }
    sortie
}

/// Recalcule une clôture M (à partir des Z inclus) ou A (à partir des M incluses), dans l'ordre
/// de leurs numéros, et de la clôture précédente du même niveau.
#[must_use]
pub fn verifier_cloture_superieure(
    c: &ClotureScellee,
    inclus: &[ClotureScellee],
    precedente: Option<&ClotureScellee>,
) -> Vec<IncoherenceCloture> {
    let mut sortie = Vec::new();
    let z = &c.cloture;
    let niveau_inclus = match z.niveau {
        Niveau::J => {
            ecart(
                &mut sortie,
                "CL-8.2",
                "une clôture J se vérifie par verifier_z",
            );
            return sortie;
        }
        Niveau::M => Niveau::J,
        Niveau::A => Niveau::M,
    };
    let Some((inclusions, racine)) = &z.inclusions else {
        ecart(&mut sortie, "INV-CLO-08", "inclusions absentes");
        return sortie;
    };
    // INV-CLO-08 : liste complète, ordonnée, contiguë, dans la période.
    let attendues: Vec<_> = inclus.iter().map(ClotureScellee::inclusion).collect();
    if &attendues != inclusions {
        ecart(&mut sortie, "INV-CLO-08", "inclusions ≠ clôtures fournies");
    }
    for (i, x) in inclus.iter().enumerate() {
        let k = &x.cloture;
        if k.niveau != niveau_inclus
            || x.reference.source_id != c.reference.source_id
            || k.date_debut < z.date_debut
            || k.date_fin > z.date_fin
            || x.reference.seq >= c.reference.seq
        {
            ecart(
                &mut sortie,
                "INV-CLO-08",
                format!("clôture incluse n° {} hors périmètre", k.numero_niveau),
            );
        }
        if let Some(suivante) = inclus.get(i.saturating_add(1))
            && k.numero_niveau.checked_add(1) != Some(suivante.cloture.numero_niveau)
        {
            ecart(
                &mut sortie,
                "INV-CLO-08",
                "numéros des clôtures incluses non contigus",
            );
        }
    }
    if z.niveau == Niveau::A {
        // Mois consécutifs sans trou, du premier mois d'activité à la fin de l'exercice.
        let mut contigus = inclus
            .last()
            .is_some_and(|m| m.cloture.date_fin == z.date_fin);
        for paire in inclus.windows(2) {
            if let [a, b] = paire {
                contigus &= a.cloture.date_fin.lendemain().ok() == Some(b.cloture.date_debut);
            }
        }
        if !contigus {
            ecart(&mut sortie, "INV-CLO-08", "mois de l'exercice non contigus");
        }
    }
    let hashes: Vec<_> = inclus.iter().map(|x| x.reference.hash).collect();
    if merkle::racine(z.mode, &hashes) != *racine {
        ecart(&mut sortie, "INV-CLO-03", "racine de Merkle des inclusions");
    }
    // INV-CLO-07 : additivité.
    let mut attendus = Agregats::vide();
    for x in inclus {
        match attendus.fusionner(&x.cloture.agregats) {
            Ok(a) => attendus = a,
            Err(e) => {
                ecart(&mut sortie, "INV-CLO-07", e.to_string());
                return sortie;
            }
        }
    }
    // INV-CLO-07 : additivité de la rubrique espèces (absente si aucune clôture incluse n'en a).
    match EspecesCloture::fusionner_toutes(inclus.iter().map(|x| x.cloture.especes.as_ref())) {
        Ok(e) if e == z.especes => {}
        Ok(_) => ecart(
            &mut sortie,
            "INV-CLO-07",
            "rubrique espèces ≠ Σ des clôtures incluses",
        ),
        Err(e) => ecart(&mut sortie, "INV-CLO-07", e.to_string()),
    }
    controles_communs(c, &attendus, precedente, &mut sortie);
    sortie
}
