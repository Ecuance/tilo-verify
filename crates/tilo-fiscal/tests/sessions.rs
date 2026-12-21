// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Canons de session (\`SESSION_OUVERTURE\`, \`MOUVEMENT_ESPECES\`, \`COMPTAGE\`,
//! \`SESSION_FERMETURE\`) : vecteurs figés, aller-retour strict, refus des canons non conformes,
//! propriétés de la rubrique espèces (attendu, additivité). Exigences : MS § 3.4.7, MET § 2.9,
//! CL § 3.4, INV-CLO-07, INV-CLO-13, INV-CLO-14, D-INA-06.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use proptest::prelude::*;
use tilo_fiscal::domaine::Mode;
use tilo_fiscal::jet::{RefOperateur, RefSession, VersionLogicielle};
use tilo_fiscal::numerotation::{Seq, Siren, SourceId};
use tilo_fiscal::session::*;
use tilo_fiscal::temps::{DateMetier, Horodatage};
use tilo_fiscal::ticket::Etablissement;

fn version() -> VersionLogicielle {
    VersionLogicielle::nouvelle(&format!("0.1.0+{}", "ab".repeat(64))).unwrap()
}

fn contexte(source: &str) -> ContexteSession {
    let poste = SourceId::nouveau(source).unwrap();
    ContexteSession {
        mode: poste.mode(),
        etablissement: Etablissement {
            siren: Siren::nouveau("123456789").unwrap(),
            siret: "12345678900017".to_owned(),
            nom: "Café de la Gare".to_owned(),
            adresse: "1 place de la Gare, 69000 Lyon".to_owned(),
        },
        poste,
        libelle_poste: "Caisse 1".to_owned(),
        operateur: Some(RefOperateur {
            id: "OP-1".to_owned(),
            nom_affiche: "Alice".to_owned(),
        }),
        horodatage: Horodatage::depuis_rfc3339("2027-03-15T08:00:00.000Z").unwrap(),
        tz_min: 60,
        date_metier: DateMetier::nouvelle(2027, 3, 15).unwrap(),
        version_logicielle: version(),
    }
}

fn session() -> RefSession {
    RefSession {
        source_id: SourceId::nouveau("P-E01-P01").unwrap(),
        seq: Seq::depuis_lecture(7).unwrap(),
    }
}

fn ouverture() -> SessionOuvertureCanonV1 {
    SessionOuvertureCanonV1 {
        contexte: contexte("P-E01-P01"),
        fond: Comptage {
            coupures: [(2000, 5), (100, 10)].into_iter().collect(),
            autres: BTreeMap::new(),
        },
        ntp_synchronise: true,
        referentiel_hash: None,
    }
}

fn mouvement() -> MouvementEspecesCanonV1 {
    MouvementEspecesCanonV1 {
        contexte: contexte("P-E01-P01"),
        session: session(),
        nature: NatureMouvement::Depense,
        sens: None,
        montant: 1250,
        motif_code: "FOURNITURES".to_owned(),
        motif: Some("Ampoules".to_owned()),
        justificatif: Some("FACT-2027-031".to_owned()),
        session_cible: None,
        correction_de: None,
        responsable: Some(RefOperateur {
            id: "RESP-1".to_owned(),
            nom_affiche: "Bob".to_owned(),
        }),
    }
}

#[test]
fn ouverture_vecteur_fige_et_aller_retour() {
    let o = ouverture();
    let octets = o.canoniser().unwrap();
    insta::assert_snapshot!(
        "session_ouverture_canon",
        String::from_utf8(octets.clone()).unwrap()
    );
    let relu = SessionOuvertureCanonV1::depuis_canon(&octets).unwrap();
    assert_eq!(relu, o);
    assert_eq!(o.fond.especes().unwrap(), 11_000);
}

#[test]
fn mouvement_vecteur_fige_et_aller_retour() {
    let m = mouvement();
    let octets = m.canoniser().unwrap();
    insta::assert_snapshot!(
        "mouvement_especes_canon",
        String::from_utf8(octets.clone()).unwrap()
    );
    assert_eq!(MouvementEspecesCanonV1::depuis_canon(&octets).unwrap(), m);
    assert_eq!(m.effet_tiroir().unwrap(), -1250);
}

#[test]
fn comptage_aller_retour() {
    let c = ComptageCanonV1 {
        contexte: contexte("P-E01-P01"),
        session: session(),
        comptage: Comptage {
            coupures: [(5000, 1), (50, 3)].into_iter().collect(),
            autres: [("CHEQUE".to_owned(), 4200)].into_iter().collect(),
        },
    };
    let octets = c.canoniser().unwrap();
    assert_eq!(ComptageCanonV1::depuis_canon(&octets).unwrap(), c);
}

#[test]
fn lecture_stricte() {
    let octets = mouvement().canoniser().unwrap();
    let texte = String::from_utf8(octets).unwrap();
    // Champ inconnu (schéma fermé).
    let inconnu = texte.replacen("{", "{\"aaa\":1,", 1);
    assert!(MouvementEspecesCanonV1::depuis_canon(inconnu.as_bytes()).is_err());
    // Mauvais type d'enregistrement.
    assert!(SessionOuvertureCanonV1::depuis_canon(texte.as_bytes()).is_err());
    // Nature inconnue.
    let nature = texte.replace("\"DEPENSE\"", "\"VOL\"");
    assert!(MouvementEspecesCanonV1::depuis_canon(nature.as_bytes()).is_err());
}

#[test]
fn canons_non_conformes_refuses() {
    let refuse = |m: MouvementEspecesCanonV1| assert!(m.canoniser().is_err(), "{m:?}");
    refuse(MouvementEspecesCanonV1 {
        montant: 0,
        ..mouvement()
    });
    refuse(MouvementEspecesCanonV1 {
        montant: -5,
        ..mouvement()
    });
    refuse(MouvementEspecesCanonV1 {
        nature: NatureMouvement::Transfert,
        ..mouvement()
    });
    refuse(MouvementEspecesCanonV1 {
        sens: Some(SensTransfert::Entree),
        ..mouvement()
    });
    refuse(MouvementEspecesCanonV1 {
        motif_code: "AUTRE".to_owned(),
        motif: None,
        ..mouvement()
    });
    refuse(MouvementEspecesCanonV1 {
        contexte: ContexteSession {
            operateur: None,
            ..contexte("P-E01-P01")
        },
        ..mouvement()
    });
    // Mode formation sur une source réelle (CLAUDE.md règle 4, INV-CLO-13).
    refuse(MouvementEspecesCanonV1 {
        contexte: ContexteSession {
            mode: Mode::Formation,
            ..contexte("P-E01-P01")
        },
        ..mouvement()
    });
    // Session d'un autre poste.
    refuse(MouvementEspecesCanonV1 {
        session: RefSession {
            source_id: SourceId::nouveau("P-E01-P02").unwrap(),
            seq: Seq::depuis_lecture(1).unwrap(),
        },
        ..mouvement()
    });
    // Fond : dénomination inexistante ou autre moyen.
    let mut o = ouverture();
    o.fond.coupures.insert(300, 1);
    assert!(o.canoniser().is_err());
    let mut o = ouverture();
    o.fond.autres.insert("CB".to_owned(), 100);
    assert!(o.canoniser().is_err());
    // Poste virtuel web : pas de tiroir.
    let o = SessionOuvertureCanonV1 {
        contexte: contexte("WEB-BOUTIQUE"),
        ..ouverture()
    };
    assert!(o.canoniser().is_err());
}

fn especes_strategie() -> impl Strategy<Value = Especes> {
    (
        0i64..1_000_000,
        -100_000i64..1_000_000,
        0i64..100_000,
        0i64..100_000,
        0i64..100_000,
        -100_000i64..100_000,
        proptest::option::of(0i64..2_000_000),
    )
        .prop_map(|(f, e, a, p, d, t, c)| {
            Especes {
                fond_ouverture: f,
                encaisse_net: e,
                apports: a,
                prelevements: p,
                depenses: d,
                transferts: t,
                attendu: 0,
                compte: c,
                ecart: None,
            }
            .recalculer()
            .unwrap()
        })
}

proptest! {
    /// L'attendu recalculé est toujours cohérent et l'écart vaut compté − attendu (CL § 3.4).
    #[test]
    fn especes_recalculees_coherentes(e in especes_strategie()) {
        prop_assert!(e.est_coherente());
        prop_assert_eq!(
            e.attendu,
            e.fond_ouverture + e.encaisse_net + e.apports - e.prelevements - e.depenses + e.transferts
        );
        prop_assert_eq!(e.ecart, e.compte.map(|c| c - e.attendu));
    }

    /// Additivité (INV-CLO-07) : la fusion reste cohérente, est commutative, et le compté
    /// n'est sommé que s'il est présent partout.
    #[test]
    fn especes_additives(a in especes_strategie(), b in especes_strategie()) {
        let f = a.fusionner(&b).unwrap();
        prop_assert!(f.est_coherente());
        prop_assert_eq!(f, b.fusionner(&a).unwrap());
        prop_assert_eq!(f.attendu, a.attendu + b.attendu);
        prop_assert_eq!(f.compte.is_some(), a.compte.is_some() && b.compte.is_some());
    }

    /// Aller-retour strict d'un comptage quelconque dans un canon \`COMPTAGE\`.
    #[test]
    fn comptage_aller_retour_quelconque(
        coupures in proptest::collection::btree_map(
            proptest::sample::select(DENOMINATIONS_EUR.to_vec()), 1u32..500, 0..15),
        cheques in proptest::option::of(0i64..1_000_000),
    ) {
        let mut autres = BTreeMap::new();
        if let Some(c) = cheques {
            autres.insert("CHEQUE".to_owned(), c);
        }
        let comptage = Comptage { coupures, autres };
        let attendu: i64 = comptage
            .coupures
            .iter()
            .map(|(v, n)| i64::from(*v) * i64::from(*n))
            .sum();
        prop_assert_eq!(comptage.especes().unwrap(), attendu);
        let c = ComptageCanonV1 { contexte: contexte("P-E01-P01"), session: session(), comptage };
        let octets = c.canoniser().unwrap();
        prop_assert_eq!(ComptageCanonV1::depuis_canon(&octets).unwrap(), c);
    }
}
