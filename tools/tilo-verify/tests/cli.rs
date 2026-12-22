// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Tests d'intégration du binaire `tilo-verify` : chaîne intègre, puis chaque falsification
//! (octet modifié, enregistrement supprimé, signature retirée, troncature) et les erreurs de
//! lecture. Exigences : INV-INALT-01, INV-INALT-03, INV-INALT-10, LEG-SECU, CLAUDE.md règle 7.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod commun;

use commun::{JeuEssai, SourceEssai, ancre, chemin, codes, rapport_json, tilo_verify};

#[test]
fn chaine_integre_code_0_rapport_texte_et_json() {
    let jeu = JeuEssai::simple(3);
    let dir = jeu.ecrire();
    let tete = jeu.sources[0].tete_cli();
    let [a, f] = ancre(dir.path());
    let s = tilo_verify(&["export", &chemin(dir.path()), "--tete", &tete, &a, &f]);
    assert_eq!(s.code, 0, "{}\n{}", s.stdout, s.stderr);
    assert!(
        s.stdout.contains("Source P-E01-P03 (départ : genèse)"),
        "{}",
        s.stdout
    );
    assert!(s.stdout.contains("Enregistrements examinés : 5"));
    assert!(s.stdout.contains("Résultat : INTÈGRE"));
    assert!(s.stdout.contains("RÉSULTAT GLOBAL : CHAÎNES INTÈGRES"));

    let (code, r) = rapport_json(dir.path(), &["--tete", &tete, &a, &f]);
    assert_eq!(code, 0);
    assert_eq!(r["verdict"], "INTEGRE");
    assert_eq!(r["code_sortie"], 0);
    assert_eq!(r["controles_par_type"]["ESSAI"]["examines"], 3);
    assert_eq!(r["controles_par_type"]["JET"]["examines"], 2);
    assert_eq!(r["nb_anomalies"], 0);
    assert_eq!(r["sources"][0]["nb_enregistrements"], 5);
    assert_eq!(r["sources"][0]["tete"]["seq"], 5);
    assert_eq!(r["sources"][0]["tete"], r["sources"][0]["tete_attendue"]);

    // Sans ancre ni tête : intègre avec avertissements (code 3, archivage.md § 14.4).
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 3);
    assert_eq!(r["verdict"], "AVEC_AVERTISSEMENTS");
    assert_eq!(r["nb_anomalies"], 0);
}

#[test]
fn octet_modifie_detecte() {
    let mut jeu = JeuEssai::simple(3);
    // Ticket n° 2 (ligne 4) : montant 250 → 251 dans le canon.
    assert!(jeu.enregistrements[3].contains("\"montant_ttc\":250"));
    jeu.enregistrements[3] =
        jeu.enregistrements[3].replace("\"montant_ttc\":250", "\"montant_ttc\":251");
    let dir = jeu.ecrire();
    let s = tilo_verify(&["export", &chemin(dir.path())]);
    assert_eq!(s.code, 1, "{}", s.stdout);
    assert!(s.stdout.contains("ANOMALIES DÉTECTÉES"));
    assert!(s.stdout.contains("ligne 4"), "{}", s.stdout);
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    let c = codes(&r);
    assert!(c.contains(&"HASH_INCORRECT".to_owned()), "{c:?}");
    let a = &r["sources"][0]["anomalies"][0];
    assert_eq!(a["seq"], 4);
    assert_eq!(a["invariant"], "INV-INALT-01");
    assert_eq!(a["position"]["ligne"], 4);
}

#[test]
fn octet_modifie_dans_l_en_tete_detecte() {
    let mut jeu = JeuEssai::simple(2);
    // num_doc du ticket n° 1 : 1 → 2 (en-tête haché).
    let ligne = &jeu.enregistrements[2];
    assert!(ligne.contains("\"num_doc\":1,"));
    jeu.enregistrements[2] = ligne.replace("\"num_doc\":1,", "\"num_doc\":2,");
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    let c = codes(&r);
    assert!(c.contains(&"HASH_INCORRECT".to_owned()), "{c:?}");
    assert!(c.contains(&"NUM_DOC_NON_CONTIGU".to_owned()), "{c:?}");
}

#[test]
fn enregistrement_supprime_detecte() {
    let mut jeu = JeuEssai::simple(3);
    // Suppression du ticket seq 4 et de ses signatures.
    jeu.enregistrements.remove(3);
    jeu.signatures.retain(|l| !l.contains("\"seq\":4,"));
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    let c = codes(&r);
    assert!(c.contains(&"SEQUENCE_NON_CONTIGUE".to_owned()), "{c:?}");
    assert!(c.contains(&"CHAINAGE_ROMPU".to_owned()), "{c:?}");
    assert!(c.contains(&"NUM_DOC_NON_CONTIGU".to_owned()), "{c:?}");
}

#[test]
fn enregistrement_supprime_signatures_laissees_orphelines() {
    let mut jeu = JeuEssai::simple(3);
    jeu.enregistrements.remove(3);
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    let c = codes(&r);
    assert!(c.contains(&"SIGNATURE_ORPHELINE".to_owned()), "{c:?}");
    assert_eq!(r["anomalies_generales"].as_array().unwrap().len(), 2);
}

#[test]
fn signature_retiree_detectee() {
    let mut jeu = JeuEssai::simple(3);
    // Retrait de la signature ECDSA P-384 (alg_id 513) de seq 3 : double signature exigée.
    let avant = jeu.signatures.len();
    jeu.signatures
        .retain(|l| !(l.contains("\"seq\":3,") && l.contains("\"alg_id\":513,")));
    assert_eq!(jeu.signatures.len(), avant - 1);
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    assert_eq!(codes(&r), ["SIGNATURE_MANQUANTE"]);
    assert_eq!(r["sources"][0]["anomalies"][0]["seq"], 3);
}

#[test]
fn signature_alteree_detectee() {
    let mut jeu = JeuEssai::simple(1);
    // Remplace la signature ML-DSA-87 de seq 3 par celle de seq 2 (valide, mais d'un autre hash).
    let pq = |seq: u64| {
        jeu.signatures
            .iter()
            .position(|l| l.contains(&format!("\"seq\":{seq},")) && l.contains("\"alg_id\":257,"))
            .unwrap()
    };
    let (i2, i3) = (pq(2), pq(3));
    let valeur = |l: &str| l.split("\"valeur\":").nth(1).unwrap().to_owned();
    let v2 = valeur(&jeu.signatures[i2]);
    let v3 = valeur(&jeu.signatures[i3]);
    jeu.signatures[i3] = jeu.signatures[i3].replace(&v3, &v2);
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    let c = codes(&r);
    assert!(c.contains(&"SIGNATURE_INVALIDE".to_owned()), "{c:?}");
    assert!(c.contains(&"SIGNATURE_MANQUANTE".to_owned()), "{c:?}");
}

#[test]
fn troncature_detectee_seulement_avec_tete_attendue() {
    let mut jeu = JeuEssai::simple(3);
    let tete = jeu.sources[0].tete_cli();
    // Suppression du dernier enregistrement (seq 5) et de ses signatures.
    jeu.enregistrements.pop();
    jeu.signatures.retain(|l| !l.contains("\"seq\":5,"));
    let dir = jeu.ecrire();

    // Sans tête attendue : la chaîne tronquée paraît intègre, avec un avertissement (code 3).
    let s = tilo_verify(&["export", &chemin(dir.path())]);
    assert_eq!(s.code, 3, "{}", s.stdout);
    assert!(
        s.stdout
            .contains("troncature de fin de chaîne ne peut pas être détectée")
    );

    // Avec --tete : troncature détectée.
    let (code, r) = rapport_json(dir.path(), &["--tete", &tete]);
    assert_eq!(code, 1);
    assert_eq!(codes(&r), ["TETE_INATTENDUE"]);
    let a = &r["sources"][0]["anomalies"][0];
    assert_eq!(a["invariant"], "INV-INALT-10");
    assert_eq!(a["index"], 4);
    let s = tilo_verify(&["export", &chemin(dir.path()), "--tete", &tete]);
    assert!(s.stdout.contains("fin de chaîne"), "{}", s.stdout);

    // Tête déclarée dans sources.json : même résultat.
    let dir2 = jeu.ecrire();
    let complet = JeuEssai {
        sources: jeu.sources,
        enregistrements: Vec::new(),
        signatures: Vec::new(),
    };
    std::fs::write(dir2.path().join("sources.json"), complet.sources_json(true)).unwrap();
    let (code, r) = rapport_json(dir2.path(), &[]);
    assert_eq!(code, 1);
    assert_eq!(codes(&r), ["TETE_INATTENDUE"]);
}

#[test]
fn exiger_tete_sans_tete_est_une_entree_incomplete() {
    let jeu = JeuEssai::simple(1);
    let dir = jeu.ecrire();
    let s = tilo_verify(&["export", &chemin(dir.path()), "--exiger-tete"]);
    assert_eq!(s.code, 2);
    assert!(s.stderr.contains("--exiger-tete"), "{}", s.stderr);
    let dir = jeu.ecrire_avec(true);
    let [a, f] = ancre(dir.path());
    let s = tilo_verify(&["export", &chemin(dir.path()), "--exiger-tete", &a, &f]);
    assert_eq!(s.code, 0, "{}", s.stdout);
}

#[test]
fn plusieurs_sources_entrelacees() {
    let jeu = JeuEssai::depuis(
        vec![
            SourceEssai::nouvelle("P-E01-P03", 2),
            SourceEssai::nouvelle("P-E01-P04", 3),
        ],
        true,
    );
    let dir = jeu.ecrire_avec(true);
    let [a, f] = ancre(dir.path());
    let (code, r) = rapport_json(dir.path(), &["--exiger-tete", &a, &f]);
    assert_eq!(code, 0, "{r:#}");
    assert_eq!(r["sources"].as_array().unwrap().len(), 2);
    assert_eq!(r["sources"][1]["source_id"], "P-E01-P04");
    assert_eq!(r["sources"][1]["nb_enregistrements"], 5);
}

#[test]
fn reordonnancement_detecte() {
    let mut jeu = JeuEssai::simple(3);
    jeu.enregistrements.swap(2, 3);
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    assert!(codes(&r).contains(&"SEQUENCE_NON_CONTIGUE".to_owned()));
}

#[test]
fn cle_d_une_autre_source_refusee() {
    // Les signatures de P-E01-P04 sont présentées pour P-E01-P03 : clés restreintes à leur source.
    let a = SourceEssai::nouvelle("P-E01-P03", 1);
    let b = SourceEssai::nouvelle("P-E01-P04", 1);
    let jeu = JeuEssai::depuis(vec![a, b], false);
    // Signatures de B conservées, et réétiquetées pour A à la place des siennes.
    let sig_b: Vec<String> = jeu
        .signatures
        .iter()
        .filter(|l| l.contains("P-E01-P04"))
        .cloned()
        .collect();
    let mut signatures = sig_b.clone();
    signatures.extend(sig_b.iter().map(|l| l.replace("P-E01-P04", "P-E01-P03")));
    let jeu2 = JeuEssai {
        sources: jeu.sources,
        enregistrements: jeu.enregistrements,
        signatures,
    };
    let dir = jeu2.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    let c = codes(&r);
    assert!(c.contains(&"CLE_NON_AUTORISEE".to_owned()), "{c:?}");
}

#[test]
fn erreurs_de_lecture_codes_1_2_4_64() {
    // Répertoire inexistant.
    let s = tilo_verify(&["export", "repertoire-inexistant-tilo"]);
    assert_eq!(s.code, 2);
    assert!(s.stderr.contains("erreur"), "{}", s.stderr);

    // Ligne de données mal formée : corruption (code 1).
    let mut jeu = JeuEssai::simple(1);
    jeu.enregistrements[1] = "{pas du json".to_owned();
    let dir = jeu.ecrire();
    let s = tilo_verify(&["export", &chemin(dir.path())]);
    assert_eq!(s.code, 1);
    assert!(s.stderr.contains("ligne 2"), "{}", s.stderr);

    // Trousseau absent.
    let jeu = JeuEssai::simple(1);
    let dir = jeu.ecrire();
    std::fs::remove_file(dir.path().join("trousseau.json")).unwrap();
    let s = tilo_verify(&["export", &chemin(dir.path())]);
    assert_eq!(s.code, 2);
    assert!(s.stderr.contains("trousseau"), "{}", s.stderr);

    // Tête mal formée : erreur d'utilisation (code 64).
    let dir = jeu.ecrire();
    let s = tilo_verify(&["export", &chemin(dir.path()), "--tete", "P-E01-P03=x"]);
    assert_eq!(s.code, 64);

    // Argument inconnu (clap) : code 64.
    let s = tilo_verify(&["export", "--option-inconnue"]);
    assert_eq!(s.code, 64);

    // Format non pris en charge (version future) : code 4.
    let sources = std::fs::read_to_string(dir.path().join("sources.json")).unwrap();
    std::fs::write(
        dir.path().join("sources.json"),
        sources.replace("TILO-VERIFY-SOURCES/1", "TILO-VERIFY-SOURCES/2"),
    )
    .unwrap();
    let s = tilo_verify(&["export", &chemin(dir.path())]);
    assert_eq!(s.code, 4, "{}", s.stderr);

    // Source déclarée sans aucun enregistrement : incomplet (code 2).
    let deux = JeuEssai::depuis(
        vec![
            SourceEssai::nouvelle("P-E01-P03", 1),
            SourceEssai::nouvelle("P-E01-P04", 1),
        ],
        false,
    );
    let mut seule = JeuEssai::depuis(deux.sources, false);
    seule.enregistrements.retain(|l| !l.contains("P-E01-P04"));
    seule.signatures.retain(|l| !l.contains("P-E01-P04"));
    let dir = seule.ecrire();
    let [a, f] = ancre(dir.path());
    let (code, r) = rapport_json(dir.path(), &[&a, &f]);
    assert_eq!(code, 2, "{r:#}");
    assert_eq!(r["verdict"], "INCOMPLET");
    assert_eq!(codes(&r), ["SOURCE_SANS_ENREGISTREMENT"]);
}

#[test]
fn fichiers_explicites_sans_repertoire() {
    let jeu = JeuEssai::simple(2);
    let dir = jeu.ecrire();
    let p = |r: &str| chemin(&dir.path().join(r));
    let s = tilo_verify(&[
        "export",
        "--enregistrements",
        &p("donnees/enregistrements.jsonl"),
        "--signatures",
        &p("donnees/signatures.jsonl"),
        "--trousseau",
        &p("trousseau.json"),
        "--sources",
        &p("sources.json"),
        "--ancre",
        &p(commun::ANCRE),
    ]);
    // Sans tête attendue : avertissement (code 3).
    assert_eq!(s.code, 3, "{}\n{}", s.stdout, s.stderr);
}

#[test]
fn genese_declaree_incoherente_detectee() {
    let jeu = JeuEssai::simple(1);
    let dir = jeu.ecrire();
    let sources = std::fs::read_to_string(dir.path().join("sources.json")).unwrap();
    let g = jeu.sources[0].genese.en_hex();
    // Premier chiffre hexadécimal forcé à une autre valeur : « 0 » fixe laissait la genèse
    // intacte une fois sur 16 (genèse aléatoire commençant déjà par 0), test instable.
    let premier = if g.starts_with('0') { "1" } else { "0" };
    let fausse = format!("{premier}{}", &g[1..]);
    std::fs::write(
        dir.path().join("sources.json"),
        sources.replacen(&g, &fausse, 1),
    )
    .unwrap();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1);
    assert_eq!(codes(&r), ["GENESE_INCOHERENTE"]);
}

#[test]
fn politique_supplementaire_et_politique_inconnue() {
    let jeu = JeuEssai::simple(1);
    let dir = jeu.ecrire();
    // Sans les politiques intégrées, POL-FR-2027-1 est inconnue : anomalie.
    std::fs::create_dir_all(dir.path().join("politiques")).unwrap();
    std::fs::write(
        dir.path().join("politiques/POL-TEST-9.json"),
        "{\"algs_acceptes\":[257,513],\"algs_obligatoires\":[257,513],\"canon_versions\":[1],\"ecole\":false,\"format\":\"TILO-VERIFY-POLITIQUE/1\",\"hash_algs\":[1],\"id\":\"POL-TEST-9\",\"rang\":2,\"tolerance_horloge_ms\":1000}\n",
    )
    .unwrap();
    let (code, r) = rapport_json(dir.path(), &["--sans-politiques-integrees"]);
    assert_eq!(code, 1);
    assert!(codes(&r).contains(&"POLITIQUE_INCONNUE".to_owned()));
    assert_eq!(r["politiques"], serde_json::json!(["POL-TEST-9"]));

    // Politique « classique seul » refusée à la lecture (ADR 0001) : code 2.
    std::fs::write(
        dir.path().join("politiques/POL-TEST-9.json"),
        "{\"algs_acceptes\":[513],\"algs_obligatoires\":[513],\"canon_versions\":[1],\"ecole\":false,\"format\":\"TILO-VERIFY-POLITIQUE/1\",\"hash_algs\":[1],\"id\":\"POL-TEST-9\",\"rang\":2,\"tolerance_horloge_ms\":1000}\n",
    )
    .unwrap();
    let s = tilo_verify(&["export", &chemin(dir.path())]);
    assert_eq!(s.code, 2, "{}", s.stderr);
}

#[test]
fn ancre_externe_refuse_une_cle_substituee() {
    // Le trousseau de l'export est cohérent avec ses signatures, mais une clé n'est pas celle
    // connue hors export : la substitution est détectée grâce à l'ancre (archivage.md § 14.1).
    let jeu = JeuEssai::simple(1);
    let dir = jeu.ecrire_avec(true);
    let autre = JeuEssai::simple(1);
    std::fs::write(dir.path().join("ancre-autre.json"), autre.ancre_json()).unwrap();
    let f = chemin(&dir.path().join("ancre-autre.json"));
    let (code, r) = rapport_json(dir.path(), &["--ancre", &f]);
    assert_eq!(code, 1);
    assert_eq!(codes(&r), ["CLE_HORS_ANCRE", "CLE_HORS_ANCRE"]);
}

/// INV-INALT-09, TECH-HORO-01 : un enregistrement (de n'importe quel type, pas seulement JET)
/// daté avant le précédent au-delà de la tolérance de la politique (120 s) est signalé
/// `HORODATAGE_RECULE` ; un recul dans la tolérance ne l'est pas.
#[test]
fn horodatage_recule_detecte_sur_tous_les_types() {
    let t = commun::T0 + 10_000;
    let jeu = JeuEssai::depuis(
        vec![SourceEssai::horodatee(
            "P-E01-P03",
            &[t, t + 60_000, t, t + 120_000, t + 120_000 - 3_600_000],
        )],
        false,
    );
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &[]);
    assert_eq!(code, 1, "{r:#}");
    let anomalies: Vec<&serde_json::Value> = r["sources"][0]["anomalies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["code"] == "HORODATAGE_RECULE")
        .collect();
    assert_eq!(anomalies.len(), 1, "{r:#}");
    assert_eq!(anomalies[0]["seq"], 7);
    assert_eq!(anomalies[0]["invariant"], "INV-INALT-09");
    assert_eq!(anomalies[0]["type_enr"], "ESSAI");

    // Recul d'une minute seulement : toléré, chaîne intègre.
    let jeu = JeuEssai::depuis(
        vec![SourceEssai::horodatee("P-E01-P03", &[t, t + 60_000, t])],
        false,
    );
    let dir = jeu.ecrire();
    let (_, r) = rapport_json(dir.path(), &[]);
    assert_eq!(r["nb_anomalies"], 0, "{r:#}");
}

/// F-FIS-15 : une troncature de la queue de chaîne est détectée par comparaison à l'ancrage
/// externe, même sans tête attendue déclarée.
#[test]
fn troncature_detectee_par_l_ancrage_externe() {
    use tilo_fiscal::ancrage::{Ancrage, TeteAncree};
    let mut jeu = JeuEssai::simple(3);
    let d = jeu.sources[0].chaine.last().unwrap().clone();
    let ancrage = Ancrage::nouveau(
        tilo_fiscal::temps::Horodatage::depuis_ms_unix(1_798_000_000_000).unwrap(),
        vec![TeteAncree {
            source_id: d.en_tete.source_id.clone(),
            seq: d.en_tete.seq,
            hash: d.hash,
        }],
    )
    .unwrap();
    let hors = tempfile::tempdir().unwrap();
    let fichier_ancrage = hors.path().join("ancrage.txt");
    std::fs::write(&fichier_ancrage, ancrage.en_texte()).unwrap();
    let opt = ["--ancrage", &chemin(&fichier_ancrage)];

    // Chaîne intègre : l'ancrage concorde (code 3 : pas de jeton .tsr, avertissement).
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &opt);
    assert_eq!(code, 3, "{r}");
    assert!(codes(&r).is_empty());

    // Dernier enregistrement supprimé : ANCRAGE_TRONCATURE.
    jeu.enregistrements.pop();
    jeu.signatures.retain(|l| !l.contains("\"seq\":5,"));
    let dir = jeu.ecrire();
    let (code, r) = rapport_json(dir.path(), &opt);
    assert_eq!(code, 1);
    assert_eq!(codes(&r), ["ANCRAGE_TRONCATURE"]);

    // Ancrage altéré : illisible (non canonique).
    std::fs::write(&fichier_ancrage, ancrage.en_texte() + " ").unwrap();
    let (code, r) = rapport_json(dir.path(), &opt);
    assert_eq!(code, 1);
    assert!(codes(&r).contains(&"ANCRAGE_ILLISIBLE".to_owned()));
}
