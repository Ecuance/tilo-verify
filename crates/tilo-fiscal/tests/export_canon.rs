// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Enregistrement `EXPORT` (F-FIS-13, INA § 6.4.11) : canon `ExportCanonV1` figé (snapshot),
//! aller-retour (propriétés), scellement avec son miroir JET et contrôles métier (périmètre
//! attesté, miroir), et auteur des publications `REFERENTIEL_PUBLIE` (deux versions).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod commun;

use std::collections::BTreeMap;

use commun::{Banc, T0, date, horodatage, version};
use proptest::prelude::*;
use tilo_fiscal::attestation_export::{ExportCanonV1, PerimetreSource};
use tilo_fiscal::auteur::{AuteurAction, OrigineAction};
use tilo_fiscal::canon::ValeurCanonique;
use tilo_fiscal::chaine::{EnregistrementScelle, EtatChaine};
use tilo_fiscal::controle::{ChaineControlee, EntreeControle, controler};
use tilo_fiscal::domaine::Mode;
use tilo_fiscal::export::FORMAT_EXPORT;
use tilo_fiscal::hachage::{Empreinte512, sha512};
use tilo_fiscal::jet::{CodeJet, EvenementJet, RoleRef, sceller_evenement};
use tilo_fiscal::numerotation::SourceId;
use tilo_fiscal::referentiel::PublicationJeu;
use tilo_fiscal::temps::DateMetier;

fn auteur_bo() -> AuteurAction {
    AuteurAction::nouveau("controleur", "CONTROLEUR", OrigineAction::Backoffice, true).unwrap()
}

fn export_type(sources: Vec<PerimetreSource>) -> ExportCanonV1 {
    ExportCanonV1 {
        mode: Mode::Reel,
        nom: "export-controle-20270115T104207123Z-c3".to_owned(),
        finalite: "CONTROLE".to_owned(),
        format: FORMAT_EXPORT.to_owned(),
        periode_du: None,
        periode_au: date(),
        sources,
        nb_enregistrements: 42,
        nb_fichiers: 6,
        manifeste_sha512: sha512(b"manifeste"),
        auteur: auteur_bo(),
        instantane: horodatage(T0),
        horodatage: horodatage(T0 + 15),
        version_logicielle: version("0.1.0"),
    }
}

fn perimetre(source: &str, seq_fin: u64, hash_fin: Empreinte512) -> PerimetreSource {
    PerimetreSource {
        source_id: SourceId::nouveau(source).unwrap(),
        seq_fin,
        hash_fin,
    }
}

#[test]
fn canon_export_fige() {
    let x = export_type(vec![
        perimetre("P-E01-P01", 12, Empreinte512::depuis_octets([7; 64])),
        perimetre("SRV-E01", 3, Empreinte512::depuis_octets([8; 64])),
    ]);
    let octets = x.canoniser().unwrap();
    insta::assert_snapshot!("export_canon", String::from_utf8(octets.clone()).unwrap());
    assert_eq!(ExportCanonV1::depuis_canon(&octets).unwrap(), x);
}

#[test]
fn regles_de_forme() {
    let ok = export_type(vec![perimetre("SRV-E01", 0, sha512(b"g"))]);
    ok.valider().unwrap();
    let mut x = ok.clone();
    x.sources.clear();
    assert!(x.valider().is_err(), "périmètre vide");
    let mut x = ok.clone();
    x.sources = vec![
        perimetre("SRV-E01", 0, sha512(b"g")),
        perimetre("P-E01-P01", 0, sha512(b"g")),
    ];
    assert!(x.valider().is_err(), "sources non triées");
    let mut x = ok.clone();
    x.horodatage = horodatage(T0 - 1);
    assert!(x.valider().is_err(), "inscription avant l'instantané");
    let mut x = ok.clone();
    x.nom = "../x".to_owned();
    assert!(x.valider().is_err(), "nom avec séparateur");
    let mut x = ok.clone();
    x.periode_du = Some(DateMetier::nouvelle(2027, 2, 1).unwrap());
    assert!(x.valider().is_err(), "période inversée");
    let mut x = ok;
    x.finalite = "controle".to_owned();
    assert!(x.valider().is_err(), "finalité hors code");
}

proptest! {
    #[test]
    fn aller_retour_canon_export(
        nb in 0u64..1_000_000,
        fichiers in 1u64..50,
        seq in 0u64..10_000,
        decalage in 0i64..86_400_000,
        second_facteur: bool,
        mcp: bool,
    ) {
        let mut x = export_type(vec![
            perimetre("P-E01-P02", seq, sha512(&seq.to_be_bytes())),
            perimetre("SRV-A", seq, sha512(b"a")),
        ]);
        x.nb_enregistrements = nb;
        x.nb_fichiers = fichiers;
        x.horodatage = horodatage(T0 + decalage);
        x.auteur = if mcp {
            AuteurAction::nouveau("agent", "ADMIN", OrigineAction::Mcp("agent".into()), false).unwrap()
        } else {
            AuteurAction::nouveau("bo", "ADMIN", OrigineAction::Backoffice, second_facteur).unwrap()
        };
        let octets = x.canoniser().unwrap();
        let relu = ExportCanonV1::depuis_canon(&octets).unwrap();
        prop_assert_eq!(&relu, &x);
        prop_assert_eq!(relu.canoniser().unwrap(), octets);
    }
}

/// Chaîne d'un poste : trois connexions.
fn chaine_poste(banc: &Banc) -> Vec<EnregistrementScelle> {
    let mut etat = banc.etat_initial();
    let mut enrs = Vec::new();
    for i in 0..3 {
        let ev = banc.connexion(T0 + i, "0.1.0");
        let e = sceller_evenement(&etat, &ev, &banc.politique, &banc.signataires()).unwrap();
        etat.avancer(&e, &banc.politique).unwrap();
        enrs.push(e);
    }
    enrs
}

/// Chaîne serveur : enregistrement `EXPORT` puis son miroir JET.
fn chaine_serveur(
    banc: &Banc,
    x: &ExportCanonV1,
    miroir_altere: bool,
) -> Vec<EnregistrementScelle> {
    let mut etat: EtatChaine = banc.etat_initial();
    let e = x
        .sceller(&etat, &banc.politique, &banc.signataires())
        .unwrap();
    etat.avancer(&e, &banc.politique).unwrap();
    let mut ev = EvenementJet::nouveau(
        CodeJet::Export,
        x.horodatage,
        date(),
        banc.source.clone(),
        "Serveur",
        version("0.1.0"),
    )
    .avec_ref(e.reference(), RoleRef::MiroirDe);
    for (k, v) in x.details_miroir() {
        ev = ev.avec_detail(k, v);
    }
    if miroir_altere {
        ev = ev.avec_detail("nom", ValeurCanonique::chaine("autre-export"));
    }
    let m = sceller_evenement(&etat, &ev, &banc.politique, &banc.signataires()).unwrap();
    vec![e, m]
}

fn codes(
    poste: &Banc,
    p: &[EnregistrementScelle],
    srv: &Banc,
    s: &[EnregistrementScelle],
) -> Vec<&'static str> {
    let mut chaines = BTreeMap::new();
    chaines.insert(
        poste.source.clone(),
        ChaineControlee {
            enregistrements: p,
            depuis_genese: true,
        },
    );
    chaines.insert(
        srv.source.clone(),
        ChaineControlee {
            enregistrements: s,
            depuis_genese: true,
        },
    );
    let entree = EntreeControle {
        chaines,
        ..EntreeControle::default()
    };
    controler(&entree)
        .anomalies
        .iter()
        .map(|a| a.code)
        .collect()
}

#[test]
fn export_scelle_controle_et_falsifications() {
    let poste = Banc::nouveau("P-E01-P01");
    let srv = Banc::nouveau("SRV-E01");
    let p = chaine_poste(&poste);
    let tete = p.last().unwrap();
    let attest = |seq: u64, hash: Empreinte512| {
        export_type(vec![
            perimetre("P-E01-P01", seq, hash),
            perimetre("SRV-E01", 0, srv.genese),
        ])
    };

    // Export conforme : chaînes intègres, aucune anomalie métier.
    let x = attest(tete.en_tete.seq.get(), tete.hash);
    let s = chaine_serveur(&srv, &x, false);
    assert!(srv.verifier(&s, None).est_valide());
    assert!(codes(&poste, &p, &srv, &s).is_empty());

    // Export N + 1 : le poste a continué ; la tête attestée reste un préfixe.
    let x = attest(2, p[1].hash);
    let s = chaine_serveur(&srv, &x, false);
    assert!(codes(&poste, &p, &srv, &s).is_empty());

    // Réécriture postérieure : la tête attestée diffère de la chaîne actuelle.
    let x = attest(2, sha512(b"autre"));
    let s = chaine_serveur(&srv, &x, false);
    assert_eq!(codes(&poste, &p, &srv, &s), ["EXPORT_PERIMETRE_DIVERGENT"]);

    // Troncature : position attestée absente de la chaîne actuelle.
    let x = attest(9, sha512(b"disparu"));
    let s = chaine_serveur(&srv, &x, false);
    assert_eq!(codes(&poste, &p, &srv, &s), ["EXPORT_PERIMETRE_DIVERGENT"]);

    // Miroir aux détails divergents.
    let x = attest(3, tete.hash);
    let s = chaine_serveur(&srv, &x, true);
    assert_eq!(codes(&poste, &p, &srv, &s), ["EXPORT_MIROIR_DIVERGENT"]);

    // Miroir absent.
    let s = chaine_serveur(&srv, &x, false);
    assert_eq!(codes(&poste, &p, &srv, &s[..1]), ["MIROIR_ABSENT"]);

    // Altération du canon : hash recalculé différent (chaîne non intègre).
    let mut s = chaine_serveur(&srv, &x, false);
    s[0].canon = String::from_utf8(s[0].canon.clone())
        .unwrap()
        .replace("CONTROLE", "RESTITUTION")
        .into_bytes();
    assert!(!srv.verifier(&s, None).est_valide());

    // Le périmètre de la source émettrice ne peut pas inclure l'enregistrement lui-même.
    let x = export_type(vec![perimetre("SRV-E01", 1, srv.genese)]);
    assert!(
        x.sceller(&srv.etat_initial(), &srv.politique, &srv.signataires())
            .is_err()
    );
}

#[test]
fn publication_avec_et_sans_auteur() {
    let mut p = PublicationJeu {
        perimetre: "POSTE".to_owned(),
        etablissement: "E01".to_owned(),
        jeu_hash: sha512(b"jeu"),
        jeu_precedent: None,
        nb_versions: 3,
        nb_nouvelles: 3,
        bascules_futures: Vec::new(),
        bascules_futures_nb: 0,
        version_logicielle_min: None,
        auteur: None,
    };
    let evenement = |p: &PublicationJeu| {
        let mut ev = EvenementJet::nouveau(
            CodeJet::ReferentielPublie,
            horodatage(T0),
            date(),
            SourceId::nouveau("SRV-E01").unwrap(),
            "Serveur",
            version("0.1.0"),
        );
        for (k, v) in p.details().unwrap() {
            ev = ev.avec_detail(k, v);
        }
        ev
    };
    // Version antérieure, sans auteur : toujours valide et relue.
    let ancien = evenement(&p);
    let octets = ancien.canoniser().unwrap();
    let relu = EvenementJet::depuis_canon(&octets).unwrap();
    relu.valider().unwrap();
    assert_eq!(
        PublicationJeu::depuis_evenement(&relu).unwrap().auteur,
        None
    );
    // Nouvelle version, avec auteur.
    p.auteur = Some(
        AuteurAction::nouveau(
            "agent",
            "GESTIONNAIRE",
            OrigineAction::Mcp("agent".into()),
            false,
        )
        .unwrap(),
    );
    let octets = evenement(&p).canoniser().unwrap();
    let relu = EvenementJet::depuis_canon(&octets).unwrap();
    relu.valider().unwrap();
    assert_eq!(PublicationJeu::depuis_evenement(&relu).unwrap(), p);
    // Auteur mal formé : refusé au catalogue.
    let faux = evenement(&PublicationJeu {
        auteur: None,
        ..p.clone()
    })
    .avec_detail("auteur", ValeurCanonique::chaine("MCP:agent"));
    assert!(faux.valider().is_err());
}
