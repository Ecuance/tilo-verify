// SPDX-License-Identifier: Apache-2.0 OR MIT
//! JET : canon `JetCanonV1`, catalogue (INV-INALT-08), règles du journal (INV-INALT-09/14),
//! scellement dans la chaîne de la source.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod commun;

use commun::{Banc, T0, date, horodatage, version};
use proptest::prelude::*;
use tilo_fiscal::canon::{self, ValeurCanonique};
use tilo_fiscal::chaine::{
    EnregistrementScelle, NatureAnomalie, RefEnregistrement, hash_enregistrement,
};
use tilo_fiscal::domaine::Mode;
use tilo_fiscal::hachage::Empreinte512;
use tilo_fiscal::jet::{
    CodeJet, ErreurJet, EvenementJet, Gravite, RefOperateur, RoleRef, VersionLogicielle,
    verifier_journal,
};
use tilo_fiscal::numerotation::{NatureSource, Seq, SourceId, TypeEnr};
use tilo_fiscal::signature::{RoleSignature, SignatureEnregistrement, message_a_signer};

fn source_pour(code: CodeJet) -> SourceId {
    let texte = match code.chaines().first().copied().unwrap() {
        NatureSource::Poste | NatureSource::Formation => "P-E01-P03",
        NatureSource::Web => "WEB-BOUTIQUE",
        NatureSource::ServeurEtablissement => "SRV-E01",
        NatureSource::ServeurAssujetti => "SRV-A",
    };
    SourceId::nouveau(texte).unwrap()
}

/// Événement conforme pour n'importe quel code : détails obligatoires remplis, miroir référencé,
/// responsable fourni.
fn evenement_conforme(code: CodeJet, ms: i64, texte: &str, montant: i64) -> EvenementJet {
    let mut e = EvenementJet::nouveau(
        code,
        horodatage(ms),
        date(),
        source_pour(code),
        "Libellé",
        version("1.2.3-rc.1"),
    );
    for (champ, obligatoire) in code.champs_details().unwrap_or_default() {
        if obligatoire && champ == "auteur" {
            // Auteur d'une action d'administration : objet AuteurAction exigé (EXPORT).
            let auteur = tilo_fiscal::auteur::AuteurAction::nouveau(
                "compte",
                "ADMIN",
                tilo_fiscal::auteur::OrigineAction::Backoffice,
                true,
            )
            .unwrap();
            e = e.avec_detail(champ, auteur.en_valeur());
        } else if obligatoire {
            e = e.avec_detail(champ, ValeurCanonique::chaine(texte));
        }
    }
    e = e.avec_detail_si_libre("montant", montant);
    if !code.miroir_de().is_empty() {
        let source_id = e.source_id.clone();
        e = e.avec_ref(
            RefEnregistrement {
                source_id,
                seq: Seq::depuis_lecture(41).unwrap(),
                hash: Empreinte512::depuis_octets([9; 64]),
            },
            RoleRef::MiroirDe,
        );
    }
    e.responsable = Some(RefOperateur {
        id: "U-7".to_owned(),
        nom_affiche: "Responsable".to_owned(),
    });
    e
}

trait AvecDetailSiLibre {
    fn avec_detail_si_libre(self, cle: &str, n: i64) -> Self;
}

impl AvecDetailSiLibre for EvenementJet {
    /// Ajoute un détail seulement si le schéma du code n'est pas formalisé (sinon il serait refusé).
    fn avec_detail_si_libre(self, cle: &str, n: i64) -> Self {
        if self.code.schema_details().is_none() {
            self.avec_detail(cle, ValeurCanonique::Entier(n))
        } else {
            self
        }
    }
}

#[test]
fn canon_jet_fige() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut e = banc.connexion(T0, "0.1.0");
    e.tz_min = 60;
    e.operateur = Some(RefOperateur {
        id: "U-12".to_owned(),
        nom_affiche: "Élise".to_owned(),
    });
    let octets = e.canoniser().unwrap();
    insta::assert_snapshot!(
        "jet_connexion_canon",
        String::from_utf8(octets.clone()).unwrap()
    );
    assert_eq!(EvenementJet::depuis_canon(&octets).unwrap(), e);
}

#[test]
fn tous_les_codes_font_l_aller_retour() {
    for code in CodeJet::TOUS {
        let e = evenement_conforme(*code, T0, "x", 1);
        let octets = e
            .canoniser()
            .unwrap_or_else(|err| panic!("{}: {err}", code.nom()));
        assert_eq!(
            EvenementJet::depuis_canon(&octets).unwrap(),
            e,
            "{}",
            code.nom()
        );
    }
}

proptest! {
    #[test]
    fn aller_retour_canon_jet(i in 0usize..79, ms in 0i64..4_000_000_000_000, texte in "\\PC{1,30}", montant in -1_000_000i64..1_000_000) {
        let code = CodeJet::TOUS[i];
        let e = evenement_conforme(code, ms, &canon::normaliser_texte(&texte), montant);
        let octets = e.canoniser().unwrap();
        let relu = EvenementJet::depuis_canon(&octets).unwrap();
        prop_assert_eq!(&relu, &e);
        prop_assert_eq!(relu.canoniser().unwrap(), octets);
    }
}

#[test]
fn champ_inconnu_et_code_inconnu_refuses() {
    let banc = Banc::nouveau("P-E01-P03");
    let e = banc.connexion(T0, "0.1.0");
    let ValeurCanonique::Objet(mut m) = e.en_valeur() else {
        panic!()
    };
    m.insert("intrus".to_owned(), ValeurCanonique::Entier(1));
    let octets = canon::encoder(&ValeurCanonique::Objet(m.clone())).unwrap();
    assert_eq!(
        EvenementJet::depuis_canon(&octets).unwrap_err(),
        ErreurJet::ChampInconnu("intrus".to_owned())
    );
    m.remove("intrus");
    m.insert("code".to_owned(), ValeurCanonique::chaine("AUDIT_EVENT"));
    let octets = canon::encoder(&ValeurCanonique::Objet(m)).unwrap();
    assert!(matches!(
        EvenementJet::depuis_canon(&octets),
        Err(ErreurJet::CodeInconnu(_))
    ));
}

#[test]
fn regles_du_catalogue() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut e = banc.connexion(T0, "0.1.0");
    e.gravite = Gravite::Critique;
    assert!(matches!(
        e.valider(),
        Err(ErreurJet::GraviteNonAdmise { .. })
    ));

    let mut e = banc.connexion(T0, "0.1.0");
    e.details.remove("terminal");
    assert!(matches!(
        e.valider(),
        Err(ErreurJet::DetailManquant {
            champ: "terminal",
            ..
        })
    ));

    let e = banc
        .connexion(T0, "0.1.0")
        .avec_detail("pin_saisi", ValeurCanonique::chaine("1234"));
    assert!(matches!(e.valider(), Err(ErreurJet::DetailInconnu { .. })));

    // Un poste n'émet pas TROU_DETECTE (chaîne S uniquement).
    let mut e = evenement_conforme(CodeJet::TrouDetecte, T0, "x", 0);
    e.source_id = SourceId::nouveau("P-E01-P03").unwrap();
    assert!(matches!(
        e.valider(),
        Err(ErreurJet::ChaineNonAutorisee { .. })
    ));

    // Miroir sans référence MIROIR_DE.
    let mut e = evenement_conforme(CodeJet::ContrePassation, T0, "x", 0);
    e.refs.clear();
    assert_eq!(
        e.valider(),
        Err(ErreurJet::MiroirSansReference("CONTRE_PASSATION"))
    );

    // ENTREE_ECOLE exige un responsable ; pas dans une base formation.
    let mut e = evenement_conforme(CodeJet::EntreeEcole, T0, "x", 0);
    e.responsable = None;
    assert_eq!(
        e.valider(),
        Err(ErreurJet::ResponsableRequis("ENTREE_ECOLE"))
    );
    let mut e = evenement_conforme(CodeJet::EntreeEcole, T0, "x", 0);
    e.source_id = SourceId::nouveau("F-E01-P03").unwrap();
    e.mode = Mode::Formation;
    assert!(matches!(
        e.valider(),
        Err(ErreurJet::ChaineNonAutorisee { .. })
    ));

    // Mode FORMATION sur une source réelle.
    let mut e = banc.connexion(T0, "0.1.0");
    e.mode = Mode::Formation;
    assert!(matches!(e.valider(), Err(ErreurJet::ModeIncoherent { .. })));

    // Libellé trop long.
    let mut e = banc.connexion(T0, "0.1.0");
    e.libelle_source = "x".repeat(201);
    assert!(matches!(
        e.valider(),
        Err(ErreurJet::ValeurInvalide {
            champ: "libelle",
            ..
        })
    ));
}

#[test]
fn version_logicielle() {
    assert!(VersionLogicielle::nouvelle(&format!("1.2.3+{}", "0".repeat(128))).is_ok());
    assert!(VersionLogicielle::nouvelle(&format!("1.2.3-beta.2+{}", "f".repeat(128))).is_ok());
    for mauvaise in [
        "1.2.3",
        "1.2+abc",
        &format!("01.2.3+{}", "0".repeat(128)),
        &format!("1.2.3+{}", "A".repeat(128)),
        &format!("1.2.3+{}", "0".repeat(64)),
    ] {
        assert!(VersionLogicielle::nouvelle(mauvaise).is_err(), "{mauvaise}");
    }
    assert_eq!(version("0.1.0").semver(), "0.1.0");
}

#[test]
fn jet_scelle_et_verifie_dans_la_chaine() {
    let banc = Banc::nouveau("P-E01-P03");
    let chaine = banc.chaine(1);
    assert!(banc.verifier(&chaine, None).est_valide());
    assert!(verifier_journal(&chaine, 120_000).is_empty());
    let relu = EvenementJet::depuis_canon(&chaine[0].canon).unwrap();
    assert_eq!(relu.code, CodeJet::Demarrage);
    assert_eq!(relu.version_logicielle, version("0.1.0"));
}

#[test]
fn jet_hors_catalogue_detecte_a_la_verification() {
    // Enregistrement JET forgé par l'API brute (contournant sceller) mais correctement signé :
    // INV-INALT-08 le détecte.
    let banc = Banc::nouveau("P-E01-P03");
    let mut etat = banc.etat_initial();
    let premier = banc.sceller_jet(&mut etat, &banc.demarrage(T0, "0.1.0"));
    let mut faux = banc.connexion(T0 + 10, "0.1.0");
    faux.gravite = Gravite::Critique;
    let canon = canon::encoder(&faux.en_valeur()).unwrap();
    let mut en_tete = etat.preparer(TypeEnr::JET, &banc.politique).unwrap();
    en_tete.type_enr = TypeEnr::JET;
    let hash = hash_enregistrement(&en_tete, &canon).unwrap();
    let signatures = banc
        .signataires()
        .iter()
        .map(|s| {
            let tbs = message_a_signer(
                Mode::Reel,
                s.alg_id(),
                &s.key_id(),
                RoleSignature::Emetteur,
                en_tete.hash_alg,
                &hash,
                &en_tete.politique_id,
            )
            .unwrap();
            SignatureEnregistrement {
                alg_id: s.alg_id(),
                key_id: s.key_id(),
                role: RoleSignature::Emetteur,
                valeur: s.signer(&tbs).unwrap(),
            }
        })
        .collect();
    let forge = EnregistrementScelle {
        en_tete,
        canon,
        hash,
        signatures,
    };
    let r = banc.verifier(&[premier, forge], None);
    assert_eq!(r.anomalies.len(), 1, "{:#?}", r.anomalies);
    assert!(matches!(
        &r.anomalies[0].nature,
        NatureAnomalie::JetNonConforme { .. }
    ));
    assert_eq!(r.anomalies[0].nature.invariant(), "INV-INALT-08");
}

#[test]
fn changement_de_version_doit_etre_porte_par_version_logiciel() {
    let banc = Banc::nouveau("P-E01-P03");
    // Conforme : DEMARRAGE (nouvelle version) puis VERSION_LOGICIEL.
    let mut etat = banc.etat_initial();
    let conforme = vec![
        banc.sceller_jet(&mut etat, &banc.demarrage(T0, "0.1.0")),
        banc.sceller_ticket(&mut etat, 1),
        banc.sceller_jet(&mut etat, &banc.demarrage(T0 + 5000, "0.2.0")),
        banc.sceller_jet(
            &mut etat,
            &banc.version_logiciel(T0 + 5001, "0.1.0", "0.2.0"),
        ),
        banc.sceller_jet(&mut etat, &banc.connexion(T0 + 6000, "0.2.0")),
    ];
    assert!(banc.verifier(&conforme, None).est_valide());
    assert!(verifier_journal(&conforme, 120_000).is_empty());

    // Non conforme : la nouvelle version apparaît sans VERSION_LOGICIEL.
    let mut etat = banc.etat_initial();
    let fautive = vec![
        banc.sceller_jet(&mut etat, &banc.demarrage(T0, "0.1.0")),
        banc.sceller_jet(&mut etat, &banc.demarrage(T0 + 5000, "0.2.0")),
        banc.sceller_jet(&mut etat, &banc.connexion(T0 + 6000, "0.2.0")),
    ];
    let anomalies = verifier_journal(&fautive, 120_000);
    assert_eq!(anomalies.len(), 1, "{anomalies:#?}");
    assert!(matches!(
        &anomalies[0].nature,
        NatureAnomalie::VersionNonJustifiee { .. }
    ));
    assert_eq!(anomalies[0].nature.invariant(), "INV-INALT-14");
}

#[test]
fn recul_d_horloge_sans_heure_corrigee() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut etat = banc.etat_initial();
    let chaine = vec![
        banc.sceller_jet(&mut etat, &banc.demarrage(T0, "0.1.0")),
        banc.sceller_jet(&mut etat, &banc.connexion(T0 - 60_000, "0.1.0")),
        banc.sceller_jet(&mut etat, &banc.connexion(T0 - 3_600_000, "0.1.0")),
    ];
    let anomalies = verifier_journal(&chaine, 120_000);
    assert_eq!(
        anomalies.len(),
        1,
        "un recul de 60 s est toléré, pas d'une heure : {anomalies:#?}"
    );
    assert!(matches!(
        anomalies[0].nature,
        NatureAnomalie::HorodatageRecule {
            recul_ms: 3_540_000
        }
    ));
}

/// INV-INALT-09, TECH-HORO-01 : la chronologie porte sur tous les enregistrements horodatés ;
/// seul `HEURE_CORRIGEE` peut reculer et devient la nouvelle référence ; l'horodatage du
/// dernier enregistrement déjà admis (`precedent`) est pris en compte.
#[test]
fn chronologie_heure_corrigee_et_precedent() {
    use tilo_fiscal::chaine::chronologie::{horodatage_canon, verifier_chronologie};
    let banc = Banc::nouveau("P-E01-P03");
    let mut etat = banc.etat_initial();
    let chaine = vec![
        banc.sceller_jet(&mut etat, &banc.demarrage(T0, "0.1.0")),
        banc.sceller_jet(
            &mut etat,
            &evenement_conforme(CodeJet::HeureCorrigee, T0 - 3_600_000, "x", 1),
        ),
        banc.sceller_jet(&mut etat, &banc.connexion(T0 - 3_590_000, "0.1.0")),
        // Ticket sans horodatage dans le canon : ignoré.
        banc.sceller_ticket(&mut etat, 1),
    ];
    assert_eq!(horodatage_canon(&chaine[3]), None);
    assert_eq!(verifier_chronologie(None, &chaine, 0), vec![]);
    // Un recul sur un événement ordinaire est signalé, avec son rang et son seq.
    let mut etat = banc.etat_initial();
    let fautive = vec![
        banc.sceller_jet(&mut etat, &banc.demarrage(T0, "0.1.0")),
        banc.sceller_jet(&mut etat, &banc.connexion(T0 - 1, "0.1.0")),
    ];
    let a = verifier_chronologie(None, &fautive, 0);
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].index, a[0].seq), (1, Some(2)));
    assert!(verifier_chronologie(None, &fautive, 1).is_empty());
    // Référence antérieure à la suite (ingestion d'un lot) : le premier élément est contrôlé.
    let a = verifier_chronologie(Some(horodatage(T0 + 10_000)), &fautive[..1], 0);
    assert!(matches!(
        a[0].nature,
        NatureAnomalie::HorodatageRecule { recul_ms: 10_000 }
    ));
}
