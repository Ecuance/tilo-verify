// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Chaînage, scellement et vérification : chaîne valide, chaque type de falsification (INA § 9.4)
//! et propriété « toute mutation d'un octet d'une chaîne valide est détectée ».
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod commun;

use std::sync::OnceLock;

use commun::{Banc, ticket};
use proptest::prelude::*;
use tilo_fiscal::chaine::{
    EnregistrementScelle, ErreurScellement, EtatChaine, NatureAnomalie, RapportVerification,
    TeteAttendue,
};
use tilo_fiscal::hachage::{AlgoHachage, Empreinte512};
use tilo_fiscal::numerotation::{NumDoc, PolitiqueId, Seq, SourceId, TypeEnr};
use tilo_fiscal::politique::PolitiqueVerification;
use tilo_fiscal::signature::{
    AlgId, RoleSignature, Signataire, SignataireEcdsaP384, SignataireMlDsa87,
};

fn contient(rapport: &RapportVerification, predicat: impl Fn(&NatureAnomalie) -> bool) -> bool {
    rapport.anomalies.iter().any(|a| predicat(&a.nature))
}

#[test]
fn chaine_valide_verifiee_par_les_deux_implementations() {
    let banc = Banc::nouveau("P-E01-P03");
    let chaine = banc.chaine(4);
    assert_eq!(chaine.len(), 6);
    let derniere = chaine.last().unwrap();
    let tete = TeteAttendue {
        seq: derniere.en_tete.seq,
        hash: derniere.hash,
    };
    let rapport = banc.verifier(&chaine, Some(&tete));
    assert!(rapport.est_valide(), "{:#?}", rapport.anomalies);
    assert_eq!(rapport.tete, Some((derniere.en_tete.seq, derniere.hash)));
    // Numérotation : seq global, num_doc par type, chaîne secondaire par type.
    let seqs: Vec<u64> = chaine.iter().map(|e| e.en_tete.seq.get()).collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5, 6]);
    let nums: Vec<(String, u64)> = chaine
        .iter()
        .map(|e| (e.en_tete.type_enr.to_string(), e.en_tete.num_doc.get()))
        .collect();
    assert_eq!(nums[1], ("JET".to_owned(), 2));
    assert_eq!(nums[2], ("TICKET".to_owned(), 1));
    assert_eq!(chaine[0].en_tete.prev_hash, banc.genese);
    assert_eq!(chaine[0].en_tete.prev_type_hash, None);
    assert_eq!(chaine[3].en_tete.prev_type_hash, Some(chaine[2].hash));
    assert_eq!(chaine[3].en_tete.prev_hash, chaine[2].hash);
    assert!(chaine.iter().all(|e| e.signatures.len() == 2));
}

#[test]
fn alteration_d_un_octet_du_canon() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut chaine = banc.chaine(3);
    let dernier = chaine[3].canon.len() - 3;
    chaine[3].canon[dernier] ^= 0x01;
    let r = banc.verifier(&chaine, None);
    assert!(contient(&r, |n| matches!(n, NatureAnomalie::HashIncorrect)));
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::SignatureInvalide { .. }
    )));
    assert!(
        contient(&r, |n| matches!(n, NatureAnomalie::ChainageRompu)),
        "le suivant ne chaîne plus"
    );
}

#[test]
fn alteration_coherente_du_hash_detectee_par_les_signatures() {
    // L'attaquant recalcule le hash après modification : seules les signatures le trahissent.
    let banc = Banc::nouveau("P-E01-P03");
    let mut chaine = banc.chaine(1);
    let cible = &mut chaine[2];
    cible.canon = ticket(999);
    cible.hash = tilo_fiscal::chaine::hash_enregistrement(&cible.en_tete, &cible.canon).unwrap();
    let r = banc.verifier(&chaine, None);
    assert!(!contient(&r, |n| matches!(
        n,
        NatureAnomalie::HashIncorrect
    )));
    assert!(contient(
        &r,
        |n| matches!(n, NatureAnomalie::SignatureInvalide { alg, .. } if *alg == AlgId::ML_DSA_87)
    ));
    assert!(contient(
        &r,
        |n| matches!(n, NatureAnomalie::SignatureInvalide { alg, .. } if *alg == AlgId::ECDSA_P384_SHA384)
    ));
}

#[test]
fn suppression_au_milieu() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut chaine = banc.chaine(3);
    chaine.remove(3);
    let r = banc.verifier(&chaine, None);
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::SequenceNonContigue {
            attendu: 4,
            trouve: 5
        }
    )));
    assert!(contient(&r, |n| matches!(n, NatureAnomalie::ChainageRompu)));
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::NumDocNonContigu { .. }
    )));
}

#[test]
fn troncature_de_queue_detectee_par_la_tete_attendue() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut chaine = banc.chaine(3);
    let derniere = chaine.pop().unwrap();
    let tete = TeteAttendue {
        seq: derniere.en_tete.seq,
        hash: derniere.hash,
    };
    assert!(
        banc.verifier(&chaine, None).est_valide(),
        "sans tête attendue, une troncature est indétectable"
    );
    let r = banc.verifier(&chaine, Some(&tete));
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::TeteInattendue {
            attendue: 5,
            trouvee: Some(4)
        }
    )));
}

#[test]
fn reordonnancement() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut chaine = banc.chaine(3);
    chaine.swap(2, 3);
    let r = banc.verifier(&chaine, None);
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::SequenceNonContigue { .. }
    )));
    assert!(contient(&r, |n| matches!(n, NatureAnomalie::ChainageRompu)));
}

#[test]
fn insertion_d_un_enregistrement_forge() {
    let banc = Banc::nouveau("P-E01-P03");
    let chaine = banc.chaine(3);
    // Enregistrement forgé : contenu cohérent, mais signé par des clés inconnues du trousseau.
    let pirate_pq = SignataireMlDsa87::generer().unwrap();
    let pirate_cl = SignataireEcdsaP384::generer().unwrap();
    let mut etat = banc.etat_initial();
    for e in &chaine[..3] {
        etat.avancer(e, &banc.politique).unwrap();
    }
    let forge = etat
        .sceller(
            TypeEnr::TICKET,
            ticket(77),
            &banc.politique,
            &[&pirate_pq as &dyn Signataire, &pirate_cl],
        )
        .unwrap();
    let mut falsifiee = chaine.clone();
    falsifiee.insert(3, forge);
    let r = banc.verifier(&falsifiee, None);
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::CleInconnue { .. }
    )));
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::SignatureManquante { .. }
    )));
    assert!(
        contient(&r, |n| matches!(
            n,
            NatureAnomalie::SequenceNonContigue { .. }
        )),
        "le suivant n'est plus contigu"
    );
}

#[test]
fn trou_de_sequence_signe_valablement() {
    // Le poste lui-même saute un numéro (seq 4 → 6) : signatures valides, trou détecté.
    let banc = Banc::nouveau("P-E01-P03");
    let chaine = banc.chaine(2);
    let derniere = chaine.last().unwrap();
    let mut par_type = std::collections::BTreeMap::new();
    par_type.insert(
        TypeEnr::TICKET,
        (NumDoc::depuis_lecture(2).unwrap(), derniere.hash),
    );
    let etat_saute = EtatChaine::reprise(
        banc.source.clone(),
        banc.genese,
        (Seq::depuis_lecture(5).unwrap(), derniere.hash),
        par_type,
        Some(1),
    );
    let saute = etat_saute
        .sceller(
            TypeEnr::TICKET,
            ticket(3),
            &banc.politique,
            &banc.signataires(),
        )
        .unwrap();
    assert_eq!(saute.en_tete.seq.get(), 6);
    let mut falsifiee = chaine.clone();
    falsifiee.push(saute);
    let r = banc.verifier(&falsifiee, None);
    assert_eq!(r.anomalies.len(), 1, "{:#?}", r.anomalies);
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::SequenceNonContigue {
            attendu: 5,
            trouve: 6
        }
    )));
}

#[test]
fn mauvais_chainage_signe_valablement() {
    // seq contigu, signatures valides, mais prev_hash pointe ailleurs (fork).
    let banc = Banc::nouveau("P-E01-P03");
    let chaine = banc.chaine(2);
    let derniere = chaine.last().unwrap();
    let mut par_type = std::collections::BTreeMap::new();
    par_type.insert(
        TypeEnr::TICKET,
        (NumDoc::depuis_lecture(2).unwrap(), derniere.hash),
    );
    let etat_fourche = EtatChaine::reprise(
        banc.source.clone(),
        banc.genese,
        (
            derniere.en_tete.seq,
            Empreinte512::depuis_octets([0x5a; 64]),
        ),
        par_type,
        Some(1),
    );
    let fourche = etat_fourche
        .sceller(
            TypeEnr::TICKET,
            ticket(3),
            &banc.politique,
            &banc.signataires(),
        )
        .unwrap();
    let mut falsifiee = chaine.clone();
    falsifiee.push(fourche);
    let r = banc.verifier(&falsifiee, None);
    assert_eq!(r.anomalies.len(), 1, "{:#?}", r.anomalies);
    assert!(contient(&r, |n| matches!(n, NatureAnomalie::ChainageRompu)));
}

#[test]
fn signature_invalide_ou_manquante() {
    let banc = Banc::nouveau("P-E01-P03");
    let chaine = banc.chaine(2);

    let mut alteree = chaine.clone();
    alteree[2].signatures[0].valeur[10] ^= 0x04;
    let r = banc.verifier(&alteree, None);
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::SignatureInvalide { idx: 0, .. }
    )));
    assert!(contient(
        &r,
        |n| matches!(n, NatureAnomalie::SignatureManquante { alg } if *alg == AlgId::ML_DSA_87)
    ));

    // Une seule des deux signatures : refusé (ADR 0001 règle 1), dans les deux sens.
    for retiree in [AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384] {
        let mut amputee = chaine.clone();
        amputee[3].signatures.retain(|s| s.alg_id != retiree);
        assert_eq!(amputee[3].signatures.len(), 1);
        let r = banc.verifier(&amputee, None);
        assert_eq!(r.anomalies.len(), 1, "{:#?}", r.anomalies);
        assert!(contient(
            &r,
            |n| matches!(n, NatureAnomalie::SignatureManquante { alg } if *alg == retiree)
        ));
    }

    // Rôle modifié : la signature ne couvre plus le TBS et l'émetteur manque.
    let mut role = chaine.clone();
    role[2].signatures[1].role = RoleSignature::Temoin;
    let r = banc.verifier(&role, None);
    assert!(contient(&r, |n| matches!(
        n,
        NatureAnomalie::SignatureInvalide { idx: 1, .. }
    )));
}

#[test]
fn scellement_refuse_une_seule_signature() {
    let banc = Banc::nouveau("P-E01-P03");
    let etat = banc.etat_initial();
    let seul_pq: [&dyn Signataire; 1] = [&banc.pq];
    assert_eq!(
        etat.sceller(TypeEnr::TICKET, ticket(1), &banc.politique, &seul_pq)
            .unwrap_err(),
        ErreurScellement::SignataireManquant(AlgId::ECDSA_P384_SHA384)
    );
    let seul_cl: [&dyn Signataire; 1] = [&banc.cl];
    assert_eq!(
        etat.sceller(TypeEnr::TICKET, ticket(1), &banc.politique, &seul_cl)
            .unwrap_err(),
        ErreurScellement::SignataireManquant(AlgId::ML_DSA_87)
    );
}

#[test]
fn n_signatures_admises() {
    // Crypto-agilité : une signature supplémentaire valide d'un algorithme accepté ne gêne pas.
    let banc = Banc::nouveau("P-E01-P03");
    let mut chaine = banc.chaine(1);
    let extra = chaine[2].signatures[0].clone();
    chaine[2].signatures.push(extra);
    assert!(banc.verifier(&chaine, None).est_valide());
}

#[test]
fn scellement_refuse_canon_non_canonique_et_jet_hors_catalogue() {
    let banc = Banc::nouveau("P-E01-P03");
    let etat = banc.etat_initial();
    let s = banc.signataires();
    assert!(matches!(
        etat.sceller(
            TypeEnr::TICKET,
            b"{\"v\":1, \"t\":\"TICKET\"}".to_vec(),
            &banc.politique,
            &s
        ),
        Err(ErreurScellement::Canon(_))
    ));
    assert!(matches!(
        etat.sceller(
            TypeEnr::JET,
            br#"{"t":"TICKET","v":1}"#.to_vec(),
            &banc.politique,
            &s
        ),
        Err(ErreurScellement::CanonEnTeteIncoherent { .. })
    ));
    assert!(matches!(
        etat.sceller(
            TypeEnr::JET,
            br#"{"t":"JET","v":1}"#.to_vec(),
            &banc.politique,
            &s
        ),
        Err(ErreurScellement::JetNonConforme(_))
    ));
}

#[test]
fn formation_isolee() {
    let reel = Banc::nouveau("P-E01-P03");
    let formation = Banc::nouveau("F-E01-P03");
    // Politique réelle sur une source de formation : refusée.
    assert!(matches!(
        formation.etat_initial().sceller(
            TypeEnr::TICKET,
            ticket(1),
            &PolitiqueVerification::pol_fr_2027_1(),
            &formation.signataires()
        ),
        Err(ErreurScellement::PolitiqueModeIncoherent { .. })
    ));
    assert!(matches!(
        reel.etat_initial().sceller(
            TypeEnr::TICKET,
            ticket(1),
            &PolitiqueVerification::pol_fr_ecole_2027_1(),
            &reel.signataires()
        ),
        Err(ErreurScellement::PolitiqueModeIncoherent { .. })
    ));
    let chaine_formation = formation.chaine(2);
    assert!(formation.verifier(&chaine_formation, None).est_valide());
    // Les étiquettes de domaine diffèrent : la même charge ne donne pas le même hash qu'en réel.
    let chaine_reelle = reel.chaine(2);
    assert_ne!(chaine_formation[2].hash, chaine_reelle[2].hash);
}

#[test]
fn politique_retrogradee_et_avancer_strict() {
    let banc = Banc::nouveau("P-E01-P03");
    let mut etat = banc.etat_initial();
    let enr = etat
        .sceller(
            TypeEnr::TICKET,
            ticket(1),
            &banc.politique,
            &banc.signataires(),
        )
        .unwrap();
    // L'état n'avance pas tant que l'appelant ne l'a pas demandé (allocation abandonnée = rien).
    assert_eq!(etat.tete(), None);
    etat.avancer(&enr, &banc.politique).unwrap();
    assert!(matches!(
        etat.avancer(&enr, &banc.politique),
        Err(ErreurScellement::NonContigu(_))
    ));
    let rang_2 = PolitiqueVerification::nouvelle(
        PolitiqueId::nouveau("POL-FR-2027-2").unwrap(),
        2,
        vec![AlgoHachage::SHA512],
        vec![1],
        vec![AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384],
        vec![AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384],
        false,
        120_000,
    )
    .unwrap();
    let enr2 = etat
        .sceller(TypeEnr::TICKET, ticket(2), &rang_2, &banc.signataires())
        .unwrap();
    etat.avancer(&enr2, &rang_2).unwrap();
    assert!(matches!(
        etat.sceller(
            TypeEnr::TICKET,
            ticket(3),
            &banc.politique,
            &banc.signataires()
        ),
        Err(ErreurScellement::PolitiqueRetrogradee {
            rang: 1,
            dernier: 2,
            ..
        })
    ));
}

// --- Propriété : toute mutation d'une chaîne valide est détectée -----------------------------

fn banc_partage() -> &'static (Banc, Vec<EnregistrementScelle>) {
    static BANC: OnceLock<(Banc, Vec<EnregistrementScelle>)> = OnceLock::new();
    BANC.get_or_init(|| {
        let banc = Banc::nouveau("P-E01-P03");
        let chaine = banc.chaine(3);
        (banc, chaine)
    })
}

fn muter(enr: &mut EnregistrementScelle, champ: u8, position: usize, masque: u8) {
    let h = &mut enr.en_tete;
    let n_sig = enr.signatures.len();
    let sig = &mut enr.signatures[position % n_sig];
    match champ {
        0 => {
            let i = position % enr.canon.len();
            enr.canon[i] ^= masque;
        }
        1 => {
            let mut o = *enr.hash.octets();
            o[position % 64] ^= masque;
            enr.hash = Empreinte512::depuis_octets(o);
        }
        2 => {
            let mut o = *h.prev_hash.octets();
            o[position % 64] ^= masque;
            h.prev_hash = Empreinte512::depuis_octets(o);
        }
        3 => {
            h.prev_type_hash = match h.prev_type_hash {
                Some(p) => {
                    let mut o = *p.octets();
                    o[position % 64] ^= masque;
                    Some(Empreinte512::depuis_octets(o))
                }
                None => Some(Empreinte512::depuis_octets([masque; 64])),
            }
        }
        4 => {
            let i = position % sig.valeur.len();
            sig.valeur[i] ^= masque;
        }
        5 => {
            let mut o = *sig.key_id.octets();
            o[position % 64] ^= masque;
            sig.key_id = tilo_fiscal::signature::KeyId::depuis_octets(o);
        }
        6 => {
            sig.alg_id = if sig.alg_id == AlgId::ML_DSA_87 {
                AlgId::ECDSA_P384_SHA384
            } else {
                AlgId::ML_DSA_87
            };
        }
        7 => sig.role = RoleSignature::Temoin,
        8 => {
            enr.signatures.remove(position % n_sig);
        }
        9 => h.seq = Seq::depuis_lecture(h.seq.get() + 1 + (position as u64 % 3)).unwrap(),
        10 => h.num_doc = h.num_doc.succ().unwrap(),
        11 => {
            h.type_enr = if h.type_enr == TypeEnr::FACTURE {
                TypeEnr::TICKET
            } else {
                TypeEnr::FACTURE
            }
        }
        12 => h.politique_id = PolitiqueId::nouveau("POL-TEST-2").unwrap(),
        13 => h.hash_alg = AlgoHachage::depuis_code(2 + (position % 100) as u16),
        14 => h.canon_v = 2 + (position % 100) as u16,
        _ => h.source_id = SourceId::nouveau("P-E01-P04").unwrap(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 192, ..ProptestConfig::default() })]

    #[test]
    fn toute_mutation_est_detectee(index in 0usize..5, champ in 0u8..16, position in any::<usize>(), masque in 1u8..=255) {
        let (banc, chaine) = banc_partage();
        let mut falsifiee = chaine.clone();
        muter(&mut falsifiee[index], champ, position, masque);
        prop_assume!(falsifiee != *chaine);
        let rapport = banc.verifier_rapide(&falsifiee);
        prop_assert!(!rapport.est_valide(), "mutation non détectée : champ {champ}, enregistrement {index}");
    }

    #[test]
    fn suppression_ou_permutation_detectee(a in 0usize..5, b in 0usize..5) {
        let (banc, chaine) = banc_partage();
        let mut falsifiee = chaine.clone();
        if a == b {
            falsifiee.remove(a);
            // La suppression du dernier n'est visible qu'avec la tête attendue (testé à part).
            prop_assume!(a != chaine.len() - 1);
        } else {
            falsifiee.swap(a, b);
        }
        prop_assert!(!banc.verifier_rapide(&falsifiee).est_valide());
    }
}
