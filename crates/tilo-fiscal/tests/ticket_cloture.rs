// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Canons `TICKET` et `CLOTURE` : vecteurs figés, aller-retour strict, refus des tickets
//! non conformes, moteur de totaux (additivité, perpétuel). Exigences : INV-04, CL I-04,
//! INV-INALT-05, INV-CLO-04, INV-CLO-05, INV-CLO-07, INV-CLO-13.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use proptest::prelude::*;
use tilo_fiscal::cloture::{
    Agregats, Cible, ClotureCanonV1, Couverture, CumulsADate, Declenchement, Exercice, MOTEUR_V,
    Niveau, ParametresCloture, Perimetre, Perpetuel, Plage, agreger,
};
use tilo_fiscal::domaine::Mode;
use tilo_fiscal::hachage::Empreinte512;
use tilo_fiscal::jet::{RefOperateur, VersionLogicielle};
use tilo_fiscal::numerotation::{NumDoc, Seq, Siren, SourceId, TypeEnr};
use tilo_fiscal::temps::{DateMetier, Horodatage};
use tilo_fiscal::ticket::*;

fn version() -> VersionLogicielle {
    VersionLogicielle::nouvelle(&format!("0.1.0+{}", "ab".repeat(64))).unwrap()
}

fn etablissement() -> Etablissement {
    Etablissement {
        siren: Siren::nouveau("123456789").unwrap(),
        siret: "12345678900017".to_owned(),
        nom: "Café de la Gare".to_owned(),
        adresse: "1 place de la Gare, 69000 Lyon".to_owned(),
    }
}

/// HT extrait d'un TTC (arrondi demi supérieur sur les valeurs absolues), TVA par différence.
fn montants(ttc: i64, taux: u32) -> Montants {
    let t = i128::from(taux);
    let num = i128::from(ttc.abs()) * 10_000;
    let den = 10_000 + t;
    let ht_abs = i64::try_from((2 * num + den) / (2 * den)).unwrap();
    let ht = if ttc < 0 { -ht_abs } else { ht_abs };
    Montants {
        ht,
        tva: ttc - ht,
        ttc,
    }
}

fn ligne(num: u32, libelle: &str, taux: u32, pu: i64, qte: i64, signe: i64) -> LigneTicket {
    let brut = pu * qte * signe;
    let m = montants(brut, taux);
    LigneTicket {
        num,
        parent_num: None,
        ref_num: if signe < 0 { Some(num) } else { None },
        role: RoleLigne::Article,
        article_ref: ArticleRef {
            id: format!("00000000-0000-0000-0000-{num:012x}"),
            version: 1,
        },
        code_article: libelle.to_uppercase(),
        libelle: libelle.to_owned(),
        categorie: "BOISSONS".to_owned(),
        unite: "PIECE".to_owned(),
        nature_operation: "BIEN".to_owned(),
        quantite_milli: qte * 1000 * signe,
        pu,
        origine_prix: OriginePrix {
            type_origine: "LISTE".to_owned(),
            liste: Some("BASE".to_owned()),
            version_prix: Some(1),
            palier_milli: Some(0),
            menu: None,
            methode: None,
        },
        pu_affiche: None,
        prix_reference: None,
        motif_prix: None,
        prix_barre: None,
        taux_tva_bp: Some(taux),
        taux: Some(ExplicationTaux {
            code_taux: if taux == 2000 { "NORMAL" } else { "REDUIT" }.to_owned(),
            categorie_tva: "S".to_owned(),
            vatex: None,
            mention: None,
            classe_fiscale: "ALIMENTAIRE".to_owned(),
            regime_conso: "A_EMPORTER".to_owned(),
            version_regle: 1,
            version_taux: 1,
        }),
        brut,
        remises: vec![],
        remise: 0,
        total: m,
        parts_remise_ticket: vec![],
        part_remise_ticket: 0,
        net: m,
        regime: RegimeLigne::Ca,
    }
}

/// Ticket assemblé : ventilation par taux et totaux calculés depuis les lignes.
fn assembler(
    source: &str,
    nature: NatureTicket,
    lignes: Vec<LigneTicket>,
    moyen: &str,
) -> TicketCanonV1 {
    let mut tva: std::collections::BTreeMap<u32, Montants> = Default::default();
    for l in &lignes {
        let e = tva.entry(l.taux_tva_bp.unwrap()).or_default();
        *e = e.plus(&l.net).unwrap();
    }
    let tva: Vec<LigneTva> = tva
        .into_iter()
        .map(|(taux_tva_bp, montants)| LigneTva {
            taux_tva_bp,
            montants,
        })
        .collect();
    let totaux = tva
        .iter()
        .fold(Montants::ZERO, |a, v| a.plus(&v.montants).unwrap());
    let poste = SourceId::nouveau(source).unwrap();
    TicketCanonV1 {
        mode: poste.mode(),
        nature,
        correction: None,
        forme: FormeTicket::Ticket,
        lien: None,
        etablissement: etablissement(),
        poste,
        libelle_poste: "Caisse 1".to_owned(),
        operateur: Some(RefOperateur {
            id: "OP-7".to_owned(),
            nom_affiche: "Alice".to_owned(),
        }),
        session: None,
        horodatage: Horodatage::depuis_rfc3339("2027-03-15T10:42:07.123Z").unwrap(),
        tz_min: 60,
        date_metier: DateMetier::nouvelle(2027, 3, 15).unwrap(),
        base_calcul: BaseCalcul::Ttc,
        moteur_v: 1,
        lignes,
        remises_globales: vec![],
        tva,
        totaux,
        reglements: vec![Reglement {
            num: 1,
            moyen: moyen.to_owned(),
            montant: totaux.ttc,
            rendu: 0,
            ref_externe: None,
        }],
        client_ref: None,
        version_logicielle: version(),
        hors_ligne: false,
    }
}

fn vente_exemple() -> TicketCanonV1 {
    let mut t = assembler(
        "P-E01-P01",
        NatureTicket::Vente,
        vec![
            ligne(1, "Café crème", 1000, 250, 2, 1),
            ligne(2, "Bière \"blonde\"", 2000, 500, 1, 1),
        ],
        "ESPECES",
    );
    t.reglements[0].montant = 2000;
    t.reglements[0].rendu = 1000;
    t
}

fn ref_origine() -> RefDocument {
    RefDocument {
        source_id: SourceId::nouveau("P-E01-P01").unwrap(),
        seq: Seq::depuis_lecture(12).unwrap(),
        numero: numero_document(
            &SourceId::nouveau("P-E01-P01").unwrap(),
            NumDoc::depuis_lecture(5).unwrap(),
        ),
        hash: Empreinte512::depuis_octets([0x5a; 64]),
    }
}

fn annulation_exemple() -> TicketCanonV1 {
    let mut t = assembler(
        "P-E01-P01",
        NatureTicket::Annulation,
        vec![
            ligne(1, "Café crème", 1000, 250, 2, -1),
            ligne(2, "Bière \"blonde\"", 2000, 500, 1, -1),
        ],
        "ESPECES",
    );
    t.correction = Some(Correction {
        type_correction: TypeCorrection::AnnulationTotale,
        origine: ref_origine(),
        motif_code: "ERREUR_SAISIE".to_owned(),
        motif: None,
        responsable: None,
        origine_periode_close: true,
    });
    t
}

#[test]
fn ticket_vecteur_fige_et_aller_retour() {
    let t = vente_exemple();
    t.valider().unwrap();
    let octets = t.canoniser().unwrap();
    insta::assert_snapshot!(
        "ticket_vente_canon",
        String::from_utf8(octets.clone()).unwrap()
    );
    assert_eq!(TicketCanonV1::depuis_canon(&octets).unwrap(), t);
    let a = annulation_exemple();
    let octets = a.canoniser().unwrap();
    insta::assert_snapshot!(
        "ticket_annulation_canon",
        String::from_utf8(octets.clone()).unwrap()
    );
    assert_eq!(TicketCanonV1::depuis_canon(&octets).unwrap(), a);
    assert_eq!(
        numero_document(&ref_origine().source_id, NumDoc::depuis_lecture(5).unwrap()),
        "E01-P01-00000005"
    );
    assert_eq!(
        numero_document(&SourceId::nouveau("F-E01-P01").unwrap(), NumDoc::PREMIER),
        "F-E01-P01-00000001"
    );
}

fn invariant(t: &TicketCanonV1) -> &'static str {
    match t.valider() {
        Err(ErreurTicket::Incoherence { invariant, .. }) => invariant,
        autre => panic!("incohérence attendue, obtenu {autre:?}"),
    }
}

#[test]
fn tickets_non_conformes_refuses() {
    let mut t = vente_exemple();
    t.totaux.ttc += 1;
    assert_eq!(invariant(&t), "INV-04");

    let mut t = vente_exemple();
    t.reglements[0].rendu = 999;
    assert_eq!(invariant(&t), "INV-04");

    let mut t = vente_exemple();
    t.mode = Mode::Formation;
    assert_eq!(invariant(&t), "INV-CLO-13");

    let mut t = vente_exemple();
    t.correction = annulation_exemple().correction;
    assert_eq!(invariant(&t), "INV-INALT-05");

    // Annulation sans référence d'origine.
    let mut a = annulation_exemple();
    a.correction = None;
    assert_eq!(invariant(&a), "INV-INALT-05");

    // Annulation à montants positifs (signes imposés, CL I-04).
    let mut a = assembler(
        "P-E01-P01",
        NatureTicket::Annulation,
        vec![ligne(1, "Café", 1000, 250, 1, 1)],
        "ESPECES",
    );
    a.correction = annulation_exemple().correction;
    assert!(matches!(invariant(&a), "CL-I-04" | "INV-INALT-06"));

    // Rendu sur une correction interdit.
    let mut a = annulation_exemple();
    a.reglements[0].montant -= 100;
    a.reglements[0].rendu = 100;
    assert_eq!(invariant(&a), "I-VEN-07");

    // Référence croisée réel / formation.
    let mut a = annulation_exemple();
    if let Some(c) = a.correction.as_mut() {
        c.origine.source_id = SourceId::nouveau("F-E01-P01").unwrap();
    }
    assert_eq!(invariant(&a), "INV-CLO-13");

    // Champ inconnu : refus au décodage (schéma fermé).
    let octets = vente_exemple().canoniser().unwrap();
    let texte = String::from_utf8(octets)
        .unwrap()
        .replacen("{", "{\"aaa\":1,", 1);
    assert!(TicketCanonV1::depuis_canon(texte.as_bytes()).is_err());
}

fn cloture_exemple() -> ClotureCanonV1 {
    let tickets = [vente_exemple(), annulation_exemple(), vente_exemple()];
    let agregats = agreger(MOTEUR_V, &tickets).unwrap();
    let date = DateMetier::nouvelle(2027, 3, 15).unwrap();
    let exercice = Exercice {
        id: "2027".to_owned(),
        debut: DateMetier::nouvelle(2027, 1, 1).unwrap(),
        fin: DateMetier::nouvelle(2027, 12, 31).unwrap(),
    };
    let perpetuel = Perpetuel::initial(DateMetier::nouvelle(2027, 1, 2).unwrap())
        .avancer(&agregats)
        .unwrap();
    let cumuls = CumulsADate::calculer(Niveau::J, date, &exercice, None, &agregats.ca).unwrap();
    ClotureCanonV1 {
        mode: Mode::Reel,
        niveau: Niveau::J,
        perimetre: Perimetre::Source,
        cible: Cible {
            siren: Siren::nouveau("123456789").unwrap(),
            siret: Some("12345678900017".to_owned()),
            source_id: Some(SourceId::nouveau("P-E01-P01").unwrap()),
        },
        etablissement: etablissement(),
        numero_niveau: 1,
        date_debut: date,
        date_fin: date,
        exercice,
        parametres: Some(ParametresCloture {
            fuseau: "Europe/Paris".to_owned(),
            heure_coupure: "04:00".to_owned(),
            version_param: 1,
        }),
        declenchement: Declenchement::Manuel,
        operateur: None,
        horodatage: Horodatage::depuis_rfc3339("2027-03-15T22:00:00.000Z").unwrap(),
        tz_min: 60,
        moteur_v: MOTEUR_V,
        couverture: Some(Couverture {
            seq_debut: Seq::depuis_lecture(10).unwrap(),
            seq_fin: Seq::depuis_lecture(14).unwrap(),
            prev_hash_debut: Empreinte512::depuis_octets([1; 64]),
            hash_fin: Empreinte512::depuis_octets([2; 64]),
            nb_enregistrements: 5,
            plages: vec![Plage {
                type_enr: TypeEnr::TICKET,
                de: NumDoc::depuis_lecture(4).unwrap(),
                a: NumDoc::depuis_lecture(6).unwrap(),
            }],
            merkle_racine: Empreinte512::depuis_octets([3; 64]),
        }),
        inclusions: None,
        gt_periode: agregats.ca,
        agregats,
        especes: None,
        sessions: None,
        cumuls_a_date: cumuls,
        perpetuel,
        precedente: None,
        referentiel_hash: None,
        version_logicielle: version(),
    }
}

#[test]
fn cloture_vecteur_fige_et_aller_retour() {
    let c = cloture_exemple();
    c.valider().unwrap();
    // Vente 10,00 ×2, annulation −10,00 : CA 10,00 ; perpétuel absolu 30,00 (couple visible).
    assert_eq!(c.agregats.ca.ttc, 1000);
    assert_eq!(c.perpetuel.abs_ttc, 3000);
    assert_eq!(c.agregats.compteurs.corrections_periodes_anterieures, 1);
    let octets = c.canoniser().unwrap();
    insta::assert_snapshot!(
        "cloture_j_canon",
        String::from_utf8(octets.clone()).unwrap()
    );
    assert_eq!(ClotureCanonV1::depuis_canon(&octets).unwrap(), c);
    let mut faux = c.clone();
    faux.gt_periode.ttc += 1;
    assert!(faux.valider().is_err());
    let mut faux = c;
    faux.perpetuel.abs_ttc = 0;
    assert!(faux.valider().is_err());
}

fn strategie_ticket() -> impl Strategy<Value = TicketCanonV1> {
    let ligne_s = (
        prop::sample::select(vec![0u32, 550, 1000, 2000]),
        1i64..50_000,
        1i64..5,
    );
    (prop::collection::vec(ligne_s, 1..6), any::<bool>()).prop_map(|(ls, annulation)| {
        let signe = if annulation { -1 } else { 1 };
        let lignes = ls
            .into_iter()
            .enumerate()
            .map(|(i, (taux, pu, q))| {
                ligne(u32::try_from(i + 1).unwrap(), "Article", taux, pu, q, signe)
            })
            .collect();
        let nature = if annulation {
            NatureTicket::Annulation
        } else {
            NatureTicket::Vente
        };
        let mut t = assembler(
            "P-E01-P01",
            nature,
            lignes,
            if annulation { "CB" } else { "ESPECES" },
        );
        if annulation {
            t.correction = annulation_exemple().correction;
        }
        t
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn ticket_aller_retour(t in strategie_ticket()) {
        t.valider().unwrap();
        let octets = t.canoniser().unwrap();
        prop_assert_eq!(TicketCanonV1::depuis_canon(&octets).unwrap(), t);
    }

    #[test]
    fn additivite_et_perpetuel(a in prop::collection::vec(strategie_ticket(), 0..8),
                               b in prop::collection::vec(strategie_ticket(), 0..8)) {
        let ga = agreger(MOTEUR_V, &a).unwrap();
        let gb = agreger(MOTEUR_V, &b).unwrap();
        let tous: Vec<_> = a.iter().chain(b.iter()).cloned().collect();
        let gab = agreger(MOTEUR_V, &tous).unwrap();
        // INV-CLO-07 : additivité, commutativité.
        prop_assert_eq!(&ga.fusionner(&gb).unwrap(), &gab);
        prop_assert_eq!(&gb.fusionner(&ga).unwrap(), &gab);
        prop_assert_eq!(&ga.fusionner(&Agregats::vide()).unwrap(), &ga);
        // Somme des taux = total (INV-CLO-05) ; moyens = CA (INV-CLO-06).
        let ttc_taux: i64 = gab.tva.values().map(|v| v.ttc).sum();
        prop_assert_eq!(ttc_taux, gab.ca.ttc);
        let net: i64 = gab.reglements.values().map(|m| m.net).sum();
        prop_assert_eq!(net, gab.ca.ttc);
        // INV-CLO-04/05 : perpétuel = Σ périodes, abs non décroissant, abs ≥ |ttc|.
        let p0 = Perpetuel::initial(DateMetier::nouvelle(2027, 1, 1).unwrap());
        let p1 = p0.avancer(&ga).unwrap();
        let p2 = p1.avancer(&gb).unwrap();
        prop_assert_eq!(&p2, &p0.avancer(&gab).unwrap());
        prop_assert!(p1.abs_ttc >= p0.abs_ttc && p2.abs_ttc >= p1.abs_ttc);
        prop_assert!(p2.abs_ttc >= p2.ttc.abs());
        prop_assert_eq!(p2.ttc, p2.ventes_ttc + p2.annulations_ttc + p2.retours_ttc);
        prop_assert_eq!(p2.abs_ttc, p2.ventes_ttc - p2.annulations_ttc - p2.retours_ttc);
    }
}
