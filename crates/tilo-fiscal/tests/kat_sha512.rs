// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Vecteurs connus SHA-512 (FIPS 180-4, exemples NIST) et recoupement aws-lc-rs / RustCrypto.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use proptest::prelude::*;
use sha2::{Digest, Sha512};
use tilo_fiscal::hachage::sha512;

#[test]
fn vecteurs_connus_nist() {
    let cas: [(&[u8], &str); 4] = [
        (
            b"",
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        ),
        (
            b"abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
    ];
    for (entree, attendu) in cas {
        assert_eq!(sha512(entree).en_hex(), attendu);
    }
}

#[test]
fn vecteur_connu_un_million_de_a() {
    let entree = vec![b'a'; 1_000_000];
    assert_eq!(
        sha512(&entree).en_hex(),
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
    );
}

proptest! {
    #[test]
    fn aws_lc_et_rustcrypto_concordent(donnees in prop::collection::vec(any::<u8>(), 0..2048)) {
        let rustcrypto = Sha512::digest(&donnees);
        let calcule = sha512(&donnees);
        prop_assert_eq!(calcule.octets().as_slice(), rustcrypto.as_slice());
    }
}
