# tilo-fiscal

Noyau de sécurisation fiscale de Tilo (jalon J1). Crate **sans I/O** : ni réseau, ni base de
données, ni fichiers, ni horloge système (le temps est passé en paramètre). Partagée par le poste,
le serveur et `tilo-verify`. Indépendante de `tilo-domain` (crate propriétaire) : elle définit les
canons `TICKET` et `CLOTURE` en types simples (centimes `i64`, taux en points de base) ; la
conversion depuis le modèle métier vit dans `tilo-scellement`.

## Périmètre implémenté

| Module | Rôle | Références |
|---|---|---|
| `canon` | JSON canonique RFC 8785 restreint, `canon_v = 1` **PROVISOIRE** (`CANON_V_FIGE = false`) : entiers ≤ 2^53 − 1, NFC, pas de flottant ni de `null`, décodeur strict | MS § 4.1 |
| `domaine` | étiquettes `FR-TILO/…\0` (et `FR-TILO-ECOLE/…` en formation ; la conception écrit encore `FR-TILO`), cadre TLV gros-boutiste, étiquettes Merkle | MS § 4.2 |
| `hachage` | SHA-512 (`aws-lc-rs`), `hash_alg = 1` explicite | ADR 0001 |
| `numerotation` | `Seq`, `NumDoc` (successeur seulement), `SourceId` (`P-`, `F-`, `WEB-`, `SRV-`), `TypeEnr`, `PolitiqueId`, `Siren` | INA § 5, § 10.1 |
| `signature` | `AlgId` (`0x0101` ML-DSA-87 pur, `0x0201` ECDSA P-384 r‖s), `KeyId` = SHA-512(SPKI), TBS, traits `Signataire` / `Verificateur`, implémentations `aws-lc-rs` et RustCrypto, `VerificateurCroise`, trait `SignataireChaine` (TPM/HSM, non implémenté) | ADR 0001, MS § 3.3, § 4.3, INA § 10.6 |
| `politique`, `trousseau` | politiques versionnées (rang monotone, `POL-FR-2027-1` exige ML-DSA-87 **et** P-384, classique seul refusé), clés publiques restreintes à une source | MS § 4.5, § 5.1 |
| `chaine` | genèse, en-tête, hash, `EtatChaine::sceller` (pur) / `avancer`, `verifier_chaine` avec rapport typé (`NatureAnomalie` + invariant `INV-INALT-*`) | MS § 4.3, ADR 0002, INA § 9 |
| `jet` | catalogue normatif complet (79 codes, `code_v = 1`), `EvenementJet` ⇄ canon `JetCanonV1`, validation INV-INALT-08, `sceller_evenement`, `verifier_journal` (INV-INALT-09, INV-INALT-14) | INA § 6 |
| `schema` | lecteur strict de canon (champ manquant / inconnu refusé), constructeur d'objets, sommes bornées à ±(2^53 − 1) | MS § 4.1 |
| `merkle` | arbre SHA-512 à la RFC 6962 avec étiquettes de domaine (feuille, nœud, vide) | MS § 4.4 |
| `ticket` | `TicketCanonV1` (VENTE, ANNULATION, RETOUR ; 5 types de correction dont `CORRECTION_REGLEMENT`), encodage / décodage strict, `valider` (INV-04, CL I-04, INV-INALT-05, INV-CLO-13), `sceller_ticket` | MS § 3.4.1, D-ARB-01 |
| `sceau` | TBS `FR-TILO/MANIFESTE/1` et `FR-TILO/ARCHIVE/1`, signature détachée du manifeste (`FR-TILO-SIGNATURE-MANIFESTE/1`) et sceau externe du ZIP (`FR-TILO-SCEAU/1`), signatures ML-DSA-87 en base64 segmenté, vérification stricte (trousseau, politique, les deux algorithmes) | AR § 9 |
| `cloture` | `ClotureCanonV1` (J / M / A), moteur de totaux unique `agreger` / `fusionner` (INV-CLO-07), `Perpetuel::avancer` sans remise à zéro (INV-CLO-04), cumuls à date (INV-CLO-10), couverture + racine de Merkle, `sceller_cloture`, recalcul normatif `verifier_z` / `verifier_cloture_superieure` (INV-CLO-01 à 13) | CL § 2–8, § 15–17 |

Compilation Windows MSVC sans CMake ni NASM : `aws-lc-rs` avec la fonctionnalité `prebuilt-nasm`.
L'API ML-DSA d'`aws-lc-rs` 1.20 est stable : la fonctionnalité `unstable` n'est pas activée.

## Tests

Unitaires, propriétés (`proptest` : aller-retour du canon et du JET, toute mutation d'une chaîne
valide détectée), instantanés `insta` (canon, cadre, TBS, genèse, JET), KAT SHA-512 NIST,
contre-vérification croisée `aws-lc-rs` ⇄ RustCrypto (dans les deux sens, et même clé publique
ML-DSA dérivée d'une même graine).

Les instantanés de `canon_v = 1` peuvent encore changer tant que le référentiel du certificateur
n'est pas reçu (lot 1 tranché le 2026-12-18, D-CERT-03) ; une fois figés, ils ne changent plus jamais.

Licence : Apache-2.0 OR MIT (ADR 0003), car `tilo-verify` en dépend.

## Reste à faire

- Figer `canon_v = 1` et `code_v = 1` après le référentiel LNE (ADR 0003, D-CERT-02/03).
- Typer les `details` de chaque code JET (aujourd'hui : présence des champs seulement ; schémas
  d'archivage AR § 11.3 non formalisés) et gravité dépendant des détails.
- Vecteurs officiels ACVP / Wycheproof pour ML-DSA-87 et ECDSA P-384 en CI.
- Validité des certificats à la date et révocation (PKI parallèles), sur-signatures.
- Canons `SESSION`, `MOUVEMENT_ESPECES`, `NOTE`, `LOT`, `ARCHIVE` ; compteurs et espèces des
  clôtures alimentés par ces enregistrements (aujourd'hui : tickets seulement).
- Invariants inter-enregistrements INV-INALT-04, 06 (cumul des retours sur l'original), 07, 11,
  13, 15, 16 ; contrôle « une seule correction totale par original ».
- Trancher D-CAT-22 (une seule `pu` + `base_calcul` dans le canon : hypothèse de travail).
- Implémentation de `SignataireChaine` (TPM/HSM) dans une crate dédiée avec I/O.
