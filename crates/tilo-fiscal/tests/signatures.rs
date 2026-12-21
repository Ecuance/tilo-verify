// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Double signature : aller-retour par algorithme, contre-vérification croisée aws-lc-rs ⇄
//! RustCrypto, crypto-agilité (ADR 0001).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use ml_dsa::Keypair as _;
use ml_dsa::pkcs8::EncodePublicKey as _;
use ml_dsa::{MlDsa87, SigningKey as CleSignatureMlDsa};
use p384::ecdsa::SigningKey as CleSignatureP384;
use p384::ecdsa::signature::Signer as _;
use tilo_fiscal::signature::{
    AlgId, ErreurVerification, KeyId, Signataire, SignataireEcdsaP384, SignataireMlDsa87,
    Verificateur, VerificateurCroise, VerificateurEcdsaP384AwsLc, VerificateurEcdsaP384RustCrypto,
    VerificateurMlDsa87AwsLc, VerificateurMlDsa87RustCrypto,
};

const MESSAGE: &[u8] = b"FR-TILO/SIG/1\0 message de test";

fn verifier_par_tous(
    verificateurs: &[&dyn Verificateur],
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Vec<bool> {
    verificateurs
        .iter()
        .map(|v| v.verifier(spki, message, signature).is_ok())
        .collect()
}

#[test]
fn ml_dsa_87_aller_retour_et_contre_verification() {
    let signataire = SignataireMlDsa87::generer().unwrap();
    assert_eq!(signataire.alg_id(), AlgId::ML_DSA_87);
    assert_eq!(
        signataire.key_id(),
        KeyId::depuis_spki_der(signataire.spki_der())
    );
    let signature = signataire.signer(MESSAGE).unwrap();
    assert_eq!(signature.len(), 4627);
    let verificateurs: [&dyn Verificateur; 3] = [
        &VerificateurMlDsa87AwsLc,
        &VerificateurMlDsa87RustCrypto,
        &VerificateurCroise::ml_dsa_87(),
    ];
    assert_eq!(
        verifier_par_tous(&verificateurs, signataire.spki_der(), MESSAGE, &signature),
        [true; 3]
    );
    assert_eq!(
        verifier_par_tous(
            &verificateurs,
            signataire.spki_der(),
            b"autre message",
            &signature
        ),
        [false; 3]
    );
    let mut alteree = signature.clone();
    alteree[100] ^= 0x01;
    assert_eq!(
        verifier_par_tous(&verificateurs, signataire.spki_der(), MESSAGE, &alteree),
        [false; 3]
    );
    let autre = SignataireMlDsa87::generer().unwrap();
    assert_eq!(
        verifier_par_tous(&verificateurs, autre.spki_der(), MESSAGE, &signature),
        [false; 3]
    );
}

#[test]
fn ecdsa_p384_aller_retour_et_contre_verification() {
    let signataire = SignataireEcdsaP384::generer().unwrap();
    assert_eq!(signataire.alg_id(), AlgId::ECDSA_P384_SHA384);
    let signature = signataire.signer(MESSAGE).unwrap();
    assert_eq!(signature.len(), 96, "encodage fixe r‖s");
    let verificateurs: [&dyn Verificateur; 3] = [
        &VerificateurEcdsaP384AwsLc,
        &VerificateurEcdsaP384RustCrypto,
        &VerificateurCroise::ecdsa_p384(),
    ];
    assert_eq!(
        verifier_par_tous(&verificateurs, signataire.spki_der(), MESSAGE, &signature),
        [true; 3]
    );
    assert_eq!(
        verifier_par_tous(&verificateurs, signataire.spki_der(), b"autre", &signature),
        [false; 3]
    );
    let mut alteree = signature.clone();
    alteree[95] ^= 0x80;
    assert_eq!(
        verifier_par_tous(&verificateurs, signataire.spki_der(), MESSAGE, &alteree),
        [false; 3]
    );
}

#[test]
fn signature_rustcrypto_verifiee_par_aws_lc() {
    // ML-DSA-87 déterministe (RustCrypto) → vérifié par aws-lc-rs.
    let graine = [7u8; 32];
    let cle = CleSignatureMlDsa::<MlDsa87>::from_seed(&graine.into());
    let spki = cle.verifying_key().to_public_key_der().unwrap();
    let signature = cle
        .expanded_key()
        .sign_deterministic(MESSAGE, &[])
        .unwrap()
        .encode();
    assert!(
        VerificateurMlDsa87AwsLc
            .verifier(spki.as_bytes(), MESSAGE, signature.as_slice())
            .is_ok()
    );
    assert!(
        VerificateurMlDsa87AwsLc
            .verifier(spki.as_bytes(), b"x", signature.as_slice())
            .is_err()
    );

    // ECDSA P-384 RFC 6979 (RustCrypto) → vérifié par aws-lc-rs.
    let cle = CleSignatureP384::from_slice(&[0x42u8; 48]).unwrap();
    let spki = p384::pkcs8::EncodePublicKey::to_public_key_der(cle.verifying_key()).unwrap();
    let signature: p384::ecdsa::Signature = cle.sign(MESSAGE);
    assert!(
        VerificateurEcdsaP384AwsLc
            .verifier(spki.as_bytes(), MESSAGE, &signature.to_bytes())
            .is_ok()
    );
    assert!(
        VerificateurEcdsaP384AwsLc
            .verifier(spki.as_bytes(), b"x", &signature.to_bytes())
            .is_err()
    );
}

#[test]
fn meme_graine_meme_cle_publique_ml_dsa() {
    // FIPS 204 : la graine détermine la paire ; les deux implémentations doivent concorder.
    for graine in [[0u8; 32], [0xa5u8; 32], core::array::from_fn(|i| i as u8)] {
        let aws = SignataireMlDsa87::depuis_graine(&graine).unwrap();
        let rc = CleSignatureMlDsa::<MlDsa87>::from_seed(&graine.into());
        let spki_rc = rc.verifying_key().to_public_key_der().unwrap();
        assert_eq!(aws.spki_der(), spki_rc.as_bytes());
    }
}

#[test]
fn verification_croisee_detecte_un_desaccord() {
    struct ToujoursOui;
    impl Verificateur for ToujoursOui {
        fn alg_id(&self) -> AlgId {
            AlgId::ML_DSA_87
        }
        fn implementation(&self) -> &'static str {
            "factice"
        }
        fn verifier(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), ErreurVerification> {
            Ok(())
        }
    }
    let croise =
        VerificateurCroise::nouveau(Box::new(ToujoursOui), Box::new(VerificateurMlDsa87AwsLc))
            .unwrap();
    let signataire = SignataireMlDsa87::generer().unwrap();
    let resultat = croise.verifier(signataire.spki_der(), MESSAGE, &[0u8; 4627]);
    assert!(matches!(
        resultat,
        Err(ErreurVerification::DesaccordImplementations {
            acceptee: "factice",
            ..
        })
    ));
    assert!(
        VerificateurCroise::nouveau(Box::new(ToujoursOui), Box::new(VerificateurEcdsaP384AwsLc))
            .is_none()
    );
}

#[test]
fn cle_d_un_autre_algorithme_refusee() {
    let ecdsa = SignataireEcdsaP384::generer().unwrap();
    let mldsa = SignataireMlDsa87::generer().unwrap();
    let sig = mldsa.signer(MESSAGE).unwrap();
    assert!(
        VerificateurMlDsa87AwsLc
            .verifier(ecdsa.spki_der(), MESSAGE, &sig)
            .is_err()
    );
    assert!(
        VerificateurMlDsa87RustCrypto
            .verifier(ecdsa.spki_der(), MESSAGE, &sig)
            .is_err()
    );
    let sig = ecdsa.signer(MESSAGE).unwrap();
    assert!(
        VerificateurEcdsaP384AwsLc
            .verifier(mldsa.spki_der(), MESSAGE, &sig)
            .is_err()
    );
    assert!(
        VerificateurEcdsaP384RustCrypto
            .verifier(mldsa.spki_der(), MESSAGE, &sig)
            .is_err()
    );
}

#[test]
fn import_pkcs8_aller_retour() {
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
    let doc = EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap();
    let a = SignataireEcdsaP384::depuis_pkcs8(doc.as_ref()).unwrap();
    let b = SignataireEcdsaP384::depuis_pkcs8(doc.as_ref()).unwrap();
    assert_eq!(a.key_id(), b.key_id());
    assert!(SignataireMlDsa87::depuis_pkcs8(doc.as_ref()).is_err());
}

/// Export PKCS#8 des clés du serveur (fichiers hors dépôt) : l'aller-retour conserve la clé
/// (même `key_id`, signatures vérifiables), et RustCrypto relit indépendamment les deux
/// documents (même clé publique SPKI) : TECH-STO-03, ADR 0001.
#[test]
fn export_pkcs8_aller_retour_et_relecture_rustcrypto() {
    use ml_dsa::pkcs8::DecodePrivateKey as _;
    use p384::pkcs8::EncodePublicKey as _;

    let pq = SignataireMlDsa87::generer().unwrap();
    let doc = pq.vers_pkcs8().unwrap();
    assert!(!format!("{doc:?}").contains(&format!("{:?}", &doc.octets()[..4])));
    let relu = SignataireMlDsa87::depuis_pkcs8(doc.octets()).unwrap();
    assert_eq!(relu.key_id(), pq.key_id());
    let sig = relu.signer(MESSAGE).unwrap();
    VerificateurCroise::ml_dsa_87()
        .verifier(pq.spki_der(), MESSAGE, &sig)
        .unwrap();
    let rc = CleSignatureMlDsa::<MlDsa87>::from_pkcs8_der(doc.octets()).unwrap();
    assert_eq!(
        rc.verifying_key().to_public_key_der().unwrap().as_bytes(),
        pq.spki_der()
    );
    assert!(SignataireEcdsaP384::depuis_pkcs8(doc.octets()).is_err());

    let cl = SignataireEcdsaP384::generer().unwrap();
    let doc = cl.vers_pkcs8().unwrap();
    let relu = SignataireEcdsaP384::depuis_pkcs8(doc.octets()).unwrap();
    assert_eq!(relu.key_id(), cl.key_id());
    let sig = relu.signer(MESSAGE).unwrap();
    VerificateurCroise::ecdsa_p384()
        .verifier(cl.spki_der(), MESSAGE, &sig)
        .unwrap();
    let rc = CleSignatureP384::from_pkcs8_der(doc.octets()).unwrap();
    assert_eq!(
        rc.verifying_key().to_public_key_der().unwrap().as_bytes(),
        cl.spki_der()
    );
    assert!(SignataireMlDsa87::depuis_pkcs8(doc.octets()).is_err());
}
