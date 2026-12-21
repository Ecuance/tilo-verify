// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Manifeste d'archive (AR § 8) et canon \`ARCHIVE\` (AR § 9.5) : couverture d'une chaîne réelle,
//! vecteur figé, aller-retour strict, refus des manifestes non conformes, scellement dans
//! \`SRV-A\` seulement. Exigences : LEG-ARCH-01 à 03, TECH-ARCH-01, CLAUDE.md règles 6 et 7.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod commun;

use commun::Banc;
use tilo_fiscal::archive::*;
use tilo_fiscal::cloture::{Agregats, Perpetuel};
use tilo_fiscal::domaine::Mode;
use tilo_fiscal::hachage::{Empreinte512, sha512};
use tilo_fiscal::numerotation::{NumDoc, Seq, Siren, SourceId, TypeEnr};
use tilo_fiscal::temps::{DateMetier, Horodatage};

fn d(a: u16, m: u8, j: u8) -> DateMetier {
    DateMetier::nouvelle(a, m, j).unwrap()
}

fn h(o: u8) -> Empreinte512 {
    Empreinte512::depuis_octets([o; 64])
}

/// Couverture déterministe (hashes fictifs) pour le vecteur figé.
fn couverture(source: &str, o: u8) -> CouvertureArchive {
    CouvertureArchive {
        source_id: SourceId::nouveau(source).unwrap(),
        seq_debut: Seq::depuis_lecture(1).unwrap(),
        seq_fin: Seq::depuis_lecture(3).unwrap(),
        prev_hash_entree: h(o),
        hash_sortie: h(o + 1),
        nb_enregistrements: 3,
        nb_par_type: [(TypeEnr::JET, 1), (TypeEnr::TICKET, 2)]
            .into_iter()
            .collect(),
        num_doc: [
            (
                TypeEnr::JET,
                (
                    NumDoc::depuis_lecture(1).unwrap(),
                    NumDoc::depuis_lecture(1).unwrap(),
                ),
            ),
            (
                TypeEnr::TICKET,
                (
                    NumDoc::depuis_lecture(1).unwrap(),
                    NumDoc::depuis_lecture(2).unwrap(),
                ),
            ),
        ]
        .into_iter()
        .collect(),
        merkle_racine: h(o + 2),
        clotures_incluses: vec![],
    }
}

fn manifeste(couvertures: Vec<CouvertureArchive>) -> ManifesteArchiveV1 {
    let racine = racine_archive(Mode::Reel, &couvertures);
    let zero = Perpetuel::initial(d(2027, 1, 1));
    let totaux = couvertures
        .iter()
        .map(|c| {
            TotauxSource::depuis_agregats(c.source_id.clone(), &Agregats::vide(), &zero, &zero)
        })
        .collect();
    ManifesteArchiveV1 {
        nature: "A".to_owned(),
        nom: "archive-123456789-2027-A-000001.zip".to_owned(),
        siren: Siren::nouveau("123456789").unwrap(),
        raison_sociale: "Café de la Gare SARL".to_owned(),
        etablissements: vec![EtablissementArchive {
            siret: "12345678900017".to_owned(),
            etab_id: "E01".to_owned(),
            adresse: "1 place de la Gare, 69000 Lyon".to_owned(),
        }],
        exercice: (d(2027, 1, 1), d(2027, 12, 31)),
        periode_metier: (d(2027, 1, 1), d(2027, 12, 31)),
        demande: DemandeArchive {
            source_id: SourceId::nouveau("SRV-A").unwrap(),
            seq: Seq::depuis_lecture(42).unwrap(),
            hash: h(9),
            operateur: None,
            declencheur: "AUTO_CLOTURE_EXERCICE".to_owned(),
        },
        couverture: couvertures,
        merkle_racine_archive: racine,
        totaux_par_source: totaux,
        fichiers: vec![
            FichierArchive {
                chemin: "NOTICE_FR.md".to_owned(),
                taille: 1200,
                empreinte: h(20),
                lignes: None,
            },
            FichierArchive {
                chemin: "donnees/enregistrements.jsonl".to_owned(),
                taille: 34_000,
                empreinte: h(21),
                lignes: Some(6),
            },
        ],
        archive_precedente: None,
        politiques: vec!["POL-FR-2027-1".to_owned()],
        canon_versions: vec![1],
        versions_logicielles: vec![format!("0.1.0+{}", "ab".repeat(64))],
        version_archiveur: "0.1.0".to_owned(),
        justification_conformite: None,
        racines_pq: vec![h(30)],
        racines_cl: vec![h(31)],
        genere_le: Horodatage::depuis_rfc3339("2028-01-02T03:10:00.000Z").unwrap(),
        retain_until: d(2038, 12, 31),
        ecole: false,
    }
}

fn exemple() -> ManifesteArchiveV1 {
    manifeste(vec![couverture("P-E01-P01", 1), couverture("P-E01-P02", 4)])
}

#[test]
fn couverture_d_une_chaine_reelle() {
    let b = Banc::nouveau("P-E01-P01");
    let chaine = b.chaine(3);
    let c = CouvertureArchive::depuis_enregistrements(&chaine).unwrap();
    assert_eq!(c.nb_enregistrements, 5);
    assert_eq!(c.nb_par_type[&TypeEnr::TICKET], 3);
    assert_eq!(c.prev_hash_entree, b.genese);
    assert_eq!(c.hash_sortie, chaine[4].hash);
    // Trou dans la chaîne : refusé (AR § 4.2).
    let troue = [chaine[0].clone(), chaine[2].clone()];
    assert!(CouvertureArchive::depuis_enregistrements(&troue).is_err());
    let m = manifeste(vec![c]);
    m.valider().unwrap();
}

#[test]
fn manifeste_vecteur_fige_et_aller_retour() {
    let m = exemple();
    let octets = m.canoniser().unwrap();
    insta::assert_snapshot!(
        "manifeste_archive_v1",
        String::from_utf8(octets.clone()).unwrap()
    );
    assert_eq!(ManifesteArchiveV1::depuis_canon(&octets).unwrap(), m);
}

#[test]
fn manifestes_non_conformes_refuses() {
    let refuse = |m: ManifesteArchiveV1| assert!(m.canoniser().is_err());
    let mut m = exemple();
    m.merkle_racine_archive = h(99);
    refuse(m);
    let mut m = exemple();
    m.retain_until = d(2036, 12, 31);
    refuse(m);
    let mut m = exemple();
    m.fichiers.push(FichierArchive {
        chemin: "manifeste.json".to_owned(),
        taille: 1,
        empreinte: h(1),
        lignes: None,
    });
    refuse(m);
    let mut m = exemple();
    m.couverture.reverse();
    refuse(m);
    let mut m = exemple();
    m.couverture[0].nb_enregistrements = 4;
    refuse(m);
    let mut m = exemple();
    m.racines_cl.clear();
    refuse(m);
    let mut m = exemple();
    m.nom = "archive-999999999-2027-A-000001.zip".to_owned();
    refuse(m);
    // Source de formation dans une archive réelle (CLAUDE.md règle 4).
    refuse(manifeste(vec![couverture("F-E01-P01", 1)]));

    // Lecture stricte : champ inconnu, totaux de l'assujetti incohérents, autre hash_alg.
    let texte = String::from_utf8(exemple().canoniser().unwrap()).unwrap();
    let inconnu = texte.replacen("{", "{\"aaa\":1,", 1);
    assert!(ManifesteArchiveV1::depuis_canon(inconnu.as_bytes()).is_err());
    let totaux = texte.replace(
        "\"periode_ttc\":0,\"perpetuel_fin_ttc\":0",
        "\"periode_ttc\":1,\"perpetuel_fin_ttc\":0",
    );
    assert_ne!(totaux, texte);
    assert!(ManifesteArchiveV1::depuis_canon(totaux.as_bytes()).is_err());
    let sha256 = texte.replace("\"SHA-512\"", "\"SHA-256\"");
    assert!(ManifesteArchiveV1::depuis_canon(sha256.as_bytes()).is_err());
}

#[test]
fn natures_d_archive() {
    for ok in ["A", "M01", "M12", "C01", "C123", "D20280314"] {
        assert!(nature_valide(ok), "{ok}");
    }
    for ko in ["", "B", "M00", "M13", "M1", "C1", "D2028031", "A1"] {
        assert!(!nature_valide(ko), "{ko}");
    }
}

#[test]
fn enregistrement_archive_dans_srv_a_seulement() {
    let m = exemple();
    let octets = m.canoniser().unwrap();
    let signatures = vec![
        SignatureSceau {
            alg_id: 257,
            key_id: "PQ-ARCHIVE-1".to_owned(),
            valeur_sha512: h(40),
        },
        SignatureSceau {
            alg_id: 513,
            key_id: "CL-ARCHIVE-1".to_owned(),
            valeur_sha512: h(41),
        },
    ];
    let horodatage = Horodatage::depuis_rfc3339("2028-01-02T03:15:00.000Z").unwrap();
    let a = ArchiveCanonV1::depuis_manifeste(
        &m,
        &octets,
        (h(50), 123_456),
        signatures.clone(),
        vec![h(51)],
        vec!["S3_FR_1".to_owned(), "S3_FR_2".to_owned()],
        horodatage,
    )
    .unwrap();
    assert_eq!(a.manifeste_sha512, sha512(&octets));
    let canon = a.canoniser().unwrap();
    assert_eq!(ArchiveCanonV1::depuis_canon(&canon).unwrap(), a);

    // Un algorithme classique n'est jamais utilisé seul (ADR 0001) ; pas d'archive sans jeton.
    let mut seul = a.clone();
    seul.signatures_sceau.retain(|s| s.alg_id == 513);
    assert!(seul.canoniser().is_err());
    let mut sans_jeton = a.clone();
    sans_jeton.jetons_tsa.clear();
    assert!(sans_jeton.canoniser().is_err());
    // Octets du manifeste différents du manifeste annoncé.
    assert!(
        ArchiveCanonV1::depuis_manifeste(
            &m,
            b"{}",
            (h(50), 1),
            signatures,
            vec![h(51)],
            vec![],
            horodatage
        )
        .is_err()
    );

    let srv = Banc::nouveau("SRV-A");
    let enr = a
        .sceller(&srv.etat_initial(), &srv.politique, &srv.signataires())
        .unwrap();
    assert_eq!(enr.en_tete.type_enr, TypeEnr::ARCHIVE);
    let poste = Banc::nouveau("P-E01-P01");
    assert!(
        a.sceller(
            &poste.etat_initial(),
            &poste.politique,
            &poste.signataires()
        )
        .is_err()
    );
}
