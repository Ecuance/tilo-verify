# tilo-verify — vérificateur d'intégrité des données de caisse Tilo

Miroir public **en lecture seule** des deux composants open source (Apache-2.0 OR MIT) du logiciel de
caisse Tilo :

- `crates/tilo-fiscal` : sérialisation canonique, chaînage SHA-512, signatures ML-DSA-87 + ECDSA P-384,
  formats du JET, des clôtures, des exports et des archives ;
- `tools/tilo-verify` : outil en ligne de commande qui vérifie, sans aucun composant propriétaire,
  les exports de contrôle et les archives scellées (CGI art. 286 I 3° bis, BOI-TVA-DECLA-30-10-30).

Le développement a lieu dans le dépôt principal ; ce miroir est régénéré à chaque publication.
Les contributions sont bienvenues sous la règle « inbound = outbound » (Apache-2.0 OR MIT).

## Construire

```sh
cargo build --release --locked -p tilo-verify
./target/release/tilo-verify --help
```

La vérification n'utilise que des implémentations RustCrypto (indépendantes de la production).

## Licence

Au choix : Apache-2.0 (`LICENSE-APACHE`) ou MIT (`LICENSE-MIT`).
