# tilo-verify

Outil **autonome** de vérification d'intégrité des chaînes fiscales Tilo, destiné à être remis à
l'administration fiscale et à tout contrôleur (CLAUDE.md règle 7 ; conception :
[`docs/conception/archivage.md`](../../docs/conception/archivage.md) § 14, où l'outil est nommé
`tilo-verify` / `tilo-verify`).

- Aucun réseau, aucune base de données, aucun secret : l'outil lit des fichiers et produit un rapport.
- La vérification n'est pas réimplémentée : elle est déléguée à la crate
  [`tilo-fiscal`](../../crates/tilo-fiscal) (`verifier_chaine`, `verifier_journal`), la même que
  celle qui scelle les enregistrements sur les postes et le serveur.
- Chaque signature est vérifiée par **deux implémentations indépendantes** (`aws-lc-rs` et
  RustCrypto), qui doivent toutes deux l'accepter.
- Licence : **Apache-2.0 OR MIT** (ADR 0003, D-STO-13). L'outil ne dépend que de `tilo-fiscal`
  (même licence) et de crates génériques permissives (`clap`, `serde`, `serde_json`, `base64`,
  `thiserror` ; pour les archives : `der`, `x509-cert`, `cms`, `x509-tsp`, `p384`, `sha2` de
  RustCrypto, Apache-2.0 OR MIT). Non publié pour l'instant (`publish = false`).

## Usage

```text
tilo-verify export <RÉPERTOIRE> [OPTIONS]
tilo-verify export --enregistrements <F>... --signatures <F>... --trousseau <F> --sources <F> [OPTIONS]
tilo-verify archive <ARCHIVE.zip> [--ancre <F>] [--tsa-certificat <SHA512>]... [--sans-compagnons] [--json]
tilo-verify dossier <RÉPERTOIRE> [--ancre <F>] [--tsa-certificat <SHA512>]... [--json]
```

| Option | Rôle |
|---|---|
| `<RÉPERTOIRE>` | répertoire d'export (voir « Format d'entrée ») |
| `--enregistrements <F>` | fichier JSONL d'enregistrements (répétable, lu dans l'ordre donné ; remplace ceux du répertoire) |
| `--signatures <F>` | fichier JSONL de signatures (répétable) |
| `--trousseau <F>` | trousseau de clés publiques |
| `--sources <F>` | déclaration des sources (genèse, reprise, tête attendue) |
| `--politique <F>` | politique de vérification supplémentaire (répétable ; remplace `politiques/`) |
| `--sans-politiques-integrees` | n'utiliser que les politiques fournies (sans `POL-FR-2027-1` ni `POL-FR-ECOLE-2027-1`) |
| `--tete SOURCE=SEQ:HASH` | tête attendue d'une source (répétable), prioritaire sur `sources.json` : **détecte la troncature** |
| `--exiger-tete` | toute source sans tête attendue rend la vérification incomplète (code 2) |
| `--ancre <F>` | ancre de confiance externe (`TILO-VERIFY-ANCRE/1`) : liste des `key_id` admis, transmise **hors de l'export** ; toute clé du trousseau absente de l'ancre donne `CLE_HORS_ANCRE` |
| `--json` | rapport JSON au lieu du texte français |

Exemple :

```text
tilo-verify export ./export-2027 --tete P-E01-P03=186540:3f9a…(128 caractères hexadécimaux) --exiger-tete
```

### Codes de sortie

Alignés sur archivage.md § 14.4. Si plusieurs cas s'appliquent, priorité 1 > 2 > 3 > 0.

| Code | Verdict | Signification |
|---|---|---|
| 0 | `INTEGRE` | conforme : aucune anomalie, aucun avertissement |
| 1 | `ANOMALIES` | anomalie d'intégrité (falsification, corruption, suppression, troncature, incohérence métier, ligne JSONL illisible) |
| 2 | `INCOMPLET` | vérification incomplète : fichier ou répertoire absent, source sans enregistrement, tête exigée absente, original / clôture / document imprimé / jeu / couverture hors de l'export |
| 3 | `AVEC_AVERTISSEMENTS` | conforme avec réserves : pas d'ancre externe (`--ancre`), pas de tête attendue, jeu publié non exporté… |
| 4 | — | format non pris en charge (`format` inconnu, par ex. `TILO-VERIFY-SOURCES/2`) |
| 64 | — | erreur d'usage (arguments, `--tete` mal formée) |
| 70 | — | erreur interne (sérialisation du rapport, sortie standard) |

Un export conforme ne rend donc 0 qu'avec `--ancre` et une tête attendue pour chaque source.
Pour une archive, la priorité est 1 > 2 > 4 > 3 > 0 : un format non pris en charge (4) l'emporte
sur les avertissements mais jamais sur une atteinte à l'intégrité ou une archive incomplète.

## Archive d'exercice (`tilo-verify archive`)

Lit une archive `FR-TILO-ARCHIVE/1` complète (AR § 7 à § 9, § 14) **sans l'extraire** et contrôle :

1. le conteneur `FR-TILO-ZIP/1` (lecture stricte : `STORED`, ZIP64, date fixe, attributs, tri,
   `manifeste.*` en dernier, pavage contigu, CRC) ;
2. le manifeste (JSON canonique, règles internes : nommage, couverture contiguë, racine de Merkle de
   l'archive, rétention ≥ 10 ans) et le nom du fichier ;
3. chaque fichier listé (taille, SHA-512, nombre de lignes) ; une entrée non listée est une anomalie ;
4. les chaînes de `donnees/*.jsonl` avec les mêmes contrôles qu'un export (`preuves/sources.json`,
   `pki/trousseau.json`, `referentiel/jeux.jsonl`), tête attendue exigée ; la couverture recalculée
   doit égaler celle du manifeste ;
5. `manifeste.sig.json` : ML-DSA-87 **et** ECDSA P-384 des clés `SRV-A` du trousseau ;
6. `manifeste.tsr` (obligatoire) : jeton RFC 3161 sur le SHA-512 du manifeste, signature de la TSA
   (ECDSA P-384, SHA-384 ou SHA-512) ;
7. les compagnons à côté du ZIP s'ils sont présents : `.sha512` (ligne exacte), `.sig` (sceau
   `FR-TILO-SCEAU/1`, signatures du ZIP complet), `.tsr` (jeton sur le SHA-512 du ZIP) ;
8. le chaînage des archives (AR § 8.3) : `archive_precedente` du manifeste comparée à
   l'enregistrement `ARCHIVE` scellé dans `SRV-A`, continuité `prev_hash` = `hash_sortie` de la
   précédente pour chaque source reprise ; une couverture reprise apporte ses **pièces de
   contexte** (`donnees/pieces.jsonl` : clôtures antérieures citées par hash par les clôtures du
   segment, enregistrements de la période ouverte), si bien que les clôtures d'un exercice suivant
   se recalculent entièrement ;
9. les totaux de contrôle du manifeste (`totaux_par_source`) recalculés depuis les Z et le grand
   total perpétuel ;
10. la présence de la notice (`NOTICE_FR.md`, `NOTICE_FR.html`) et des sources de l'outil
    (`outils/sources/`), avertissement sinon ;
11. les preuves de conservation RFC 4998 `<nom>.zip.ers.<n>` (DER `EvidenceRecord`, SHA-512) : chaque
    horodatage vérifié sur la racine de son chemin réduit, renouvellement daté avant l'expiration
    du certificat de la TSA précédente, chaque preuve préfixe de la suivante.

`tilo-verify dossier` vérifie chaque archive d'exercice d'un répertoire puis la **série** :
numérotation sans trou ni doublon, même SIREN et même mode, exercices successifs, chaînage
(`archive_precedente` = SHA-512 du ZIP précédent), couvertures contiguës et continues, grand total
perpétuel continu. Le code de sortie est le plus grave de la série.

`--tsa-certificat` donne le SHA-512 (hexadécimal) d'un certificat de TSA reconnu, obtenu hors de
l'archive : un jeton signé par un autre certificat est alors une anomalie (`HORODATAGE_TSA_INCONNUE`) ;
sans cette option, l'origine du jeton reste un avertissement (code 3). Codes d'anomalie propres aux
archives : `ENTREE_NON_LISTEE`, `EMPREINTE_FICHIER`, `LIGNES_FICHIER`, `FICHIER_MANQUANT` (2),
`COUVERTURE_*`, `HORS_COUVERTURE`, `MANIFESTE_INCOHERENT`, `NOM_ARCHIVE`,
`MANIFESTE_SIGNATURE_INVALIDE`, `HORODATAGE_ABSENT` (2), `HORODATAGE_INVALIDE`,
`HORODATAGE_TSA_INCONNUE`, `SCEAU_EXTERNE_INVALIDE`, `ARCHIVE_PRECEDENTE_OMISE`,
`ARCHIVE_PRECEDENTE_NON_CITEE` (2), `ARCHIVE_PRECEDENTE_INCOHERENTE`, `ARCHIVE_CONTINUITE`,
`TOTAUX_CONTROLE_INCOHERENTS`, `PREUVE_ERS_MANQUANTE` (2), `PREUVE_ERS_INVALIDE`,
`PREUVE_ERS_INCOHERENTE` ; pour une série : `SERIE_TROU`, `SERIE_DOUBLON`, `SERIE_HETEROGENE`,
`SERIE_EXERCICES`, `SERIE_CHAINAGE`, `SERIE_RECOUVREMENT`, `SERIE_CONTINUITE`, `SERIE_PERPETUEL`,
`SERIE_ARCHIVE_ILLISIBLE`. Un `format` ou une version de manifeste,
de signature ou de sceau inconnus donnent le code 4.

Les archives sont produites par la crate propriétaire `tilo-archivage`, qui réutilise ce lecteur
pour vérifier chaque archive avant de l'inscrire.

## Format d'entrée (MVP)

```text
<RÉPERTOIRE>/
├── sources.json                       déclaration des sources (format propre à l'outil, ci-dessous)
├── trousseau.json                     clés publiques (format propre à l'outil, ci-dessous)
├── donnees/
│   ├── enregistrements.jsonl          (ou enregistrements-0001.jsonl, -0002… lus par ordre de nom)
│   ├── signatures.jsonl               (ou signatures-0001.jsonl…)
│   ├── pieces.jsonl                   facultatif : pièces d'autres chaînes (ex. REFERENTIEL_PUBLIE du serveur)
│   └── pieces-signatures.jsonl        signatures des pièces
├── referentiel/jeux.jsonl             facultatif : jeux de référentiel (manifeste + canons des versions)
└── politiques/*.json                  facultatif : politiques supplémentaires
```

Règles communes aux fichiers JSONL (archivage.md § 5.4) : une ligne = un objet JSON, UTF-8 sans
BOM, fin de ligne LF ; les lignes vides sont ignorées. Hashes et identifiants de clé en
**hexadécimal minuscule** (128 caractères) ; octets binaires en **base64 standard** (RFC 4648, avec
remplissage). Les champs inconnus sont refusés.

### `enregistrements.jsonl`

Conforme à archivage.md § 5.4 :

```json
{"canon":{"libelle":"Essai","numero":1,"t":"ESSAI","v":1},"canon_v":1,"hash":"<hex>","hash_alg":1,"num_doc":1,"politique_id":"POL-FR-2027-1","prev_hash":"<hex>","prev_type_hash":"<hex>","seq":3,"source_id":"P-E01-P03","type_enr":"ESSAI"}
```

- `canon` : objet canonique imbriqué. L'outil reprend **octet pour octet** la sous-chaîne `canon` de
  la ligne : c'est le flux haché et signé. Il n'est jamais re-sérialisé.
- `hash_alg` : code du registre (`1` = SHA-512). `prev_type_hash` est absent pour le premier
  enregistrement d'un type dans la source.
- L'ordre des lignes n'est **jamais trié** : les enregistrements d'une source sont vérifiés dans
  l'ordre du fichier, pour qu'un réordonnancement soit détecté. Plusieurs sources peuvent être
  entrelacées dans un même fichier.

### `signatures.jsonl`

```json
{"alg_id":257,"idx":0,"key_id":"<hex>","role":"EMETTEUR","seq":3,"source_id":"P-E01-P03","valeur":"<base64>"}
```

- `alg_id` : `257` (0x0101) = ML-DSA-87, `513` (0x0201) = ECDSA P-384 / SHA-384 (signature r‖s de
  96 octets). `role` : `EMETTEUR`, `SURSIGNATURE` ou `TEMOIN`.
- Les signatures sont rattachées à l'enregistrement `(source_id, seq)` et classées par `idx`. Une
  signature sans enregistrement est signalée (`SIGNATURE_ORPHELINE`).

### `sources.json` (format `TILO-VERIFY-SOURCES/1`, propre à l'outil)

```json
{"format":"TILO-VERIFY-SOURCES/1","sources":[
  {"source_id":"P-E01-P03",
   "genese":"<hex>",
   "genese_parametres":{"siren":"123456789","key_id_pq":"<hex>","key_id_cl":"<hex>","tete_source_precedente":"<hex, facultatif>"},
   "reprise":{"seq":1000,"hash":"<hex>","par_type":{"TICKET":{"num_doc":812,"hash":"<hex>"}},"rang_politique":1},
   "tete_attendue":{"seq":186540,"hash":"<hex>"}}]}
```

- `genese` **ou** `genese_parametres` est obligatoire. Avec les paramètres, la genèse est
  **recalculée** (MS § 4.3) et fait foi ; si `genese` est aussi donnée et diffère, l'anomalie
  `GENESE_INCOHERENTE` est rapportée.
- `reprise` (facultatif) : vérification d'un segment qui ne commence pas à `seq = 1` (après purge ou
  archive précédente) ; il faut l'état de la chaîne juste avant le segment.
- `tete_attendue` (facultatif) : dernière position et hash attendus (ACK serveur, clôture, ancrage).
- Toute source présente dans les enregistrements doit être déclarée (sinon code 2).

### `trousseau.json` (format `TILO-VERIFY-TROUSSEAU/1`, propre à l'outil)

```json
{"format":"TILO-VERIFY-TROUSSEAU/1","cles":[
  {"alg_id":257,"spki_der":"<base64 du SubjectPublicKeyInfo DER>","source_id":"P-E01-P03","key_id":"<hex, facultatif>"}]}
```

`key_id` = SHA-512(SPKI DER) est **recalculé** ; la valeur déclarée sert seulement de recoupement
(écart = code 2). `source_id` restreint la clé à une source.

### `politiques/*.json` (format `TILO-VERIFY-POLITIQUE/1`, propre à l'outil)

```json
{"format":"TILO-VERIFY-POLITIQUE/1","id":"POL-FR-2031-1","rang":2,"hash_algs":[1],"canon_versions":[1],
 "algs_obligatoires":[257],"algs_acceptes":[257,513],"ecole":false,"tolerance_horloge_ms":120000}
```

Validée par `tilo-fiscal` : une politique sans algorithme post-quantique exigé est refusée
(ADR 0001). Les politiques intégrées `POL-FR-2027-1` et `POL-FR-ECOLE-2027-1` (ML-DSA-87 **et**
ECDSA P-384 obligatoires) sont toujours connues, sauf `--sans-politiques-integrees`.

## Ce qui est vérifié

Pour chaque source déclarée, depuis la genèse (ou la reprise) :

| Contrôle | Code(s) d'anomalie | Exigence |
|---|---|---|
| hash recalculé (en-tête + canon), canon canonique et cohérent | `HASH_INCORRECT`, `CANON_INVALIDE` | INV-INALT-01 |
| `seq` contigu, `prev_hash`, `num_doc` par type, `prev_type_hash`, source | `SEQUENCE_NON_CONTIGUE`, `CHAINAGE_ROMPU`, `NUM_DOC_NON_CONTIGU`, `PREV_TYPE_HASH_INCORRECT`, `SOURCE_INCORRECTE`, `GENESE_INCOHERENTE`, `SIGNATURE_ORPHELINE` | INV-INALT-03 |
| signatures exigées présentes et valides (deux implémentations), clé connue et autorisée pour la source, algorithme accepté | `SIGNATURE_MANQUANTE`, `SIGNATURE_INVALIDE`, `CLE_INCONNUE`, `CLE_NON_AUTORISEE`, `ALGORITHME_NON_ACCEPTE`, `VERIFICATEUR_ABSENT` | LEG-SECU, ADR 0001 |
| politique connue, non rétrogradée, cohérente avec le mode (réel / formation), hash et canon admis | `POLITIQUE_INCONNUE`, `POLITIQUE_RETROGRADEE`, `POLITIQUE_MODE_INCOHERENT`, `HASH_ALG_NON_ADMIS`, `CANON_V_NON_ADMISE` | MS § 4.5, INV-INALT-16 |
| événements JET conformes au catalogue | `JET_NON_CONFORME` | INV-INALT-08 |
| changement de version logicielle justifié, pas de recul d'horloge (horodatage de **tout** enregistrement horodaté, pas seulement du JET, non antérieur au précédent au-delà de la tolérance de la politique, sauf `HEURE_CORRIGEE`) | `VERSION_NON_JUSTIFIEE`, `HORODATAGE_RECULE` | INV-INALT-14, INV-INALT-09, TECH-HORO-01 |
| tête finale = tête attendue | `TETE_INATTENDUE` | INV-INALT-10 |

### Contrôles par type d'enregistrement (`tilo_fiscal::controle`)

Après la vérification cryptographique, chaque enregistrement est relu selon son type ; le rapport
donne, par type, le nombre d'enregistrements examinés et d'anomalies.

| Type | Contrôle | Code(s) d'anomalie |
|---|---|---|
| `TICKET` | totaux internes, ventilation TVA, cumul des corrections sur l'original (INV-INALT-06) | `TICKET_ILLISIBLE`, `TICKET_INCOHERENT`, `CORRECTION_INCOHERENTE`, `ORIGINAL_ABSENT` (2) |
| `CLOTURE` | recalcul normatif du Z (tickets, sessions, espèces), M = somme des Z, exercice, grand total perpétuel (INV-CLO-*) | `CLOTURE_ILLISIBLE`, `CLOTURE_INCOHERENTE`, `CLOTURE_HORS_EXPORT` (2) |
| `SESSION`, `MOUVEMENT_ESPECES`, `COMPTAGE` | validité des canons, suivi des espèces sur la période ouverte | `SESSION_INCOHERENTE` |
| `IMPRESSION` | document imprimé existant et cohérent, rang de duplicata contigu par (document, source) | `IMPRESSION_INCOHERENTE`, `DOCUMENT_IMPRIME_INCOHERENT`, `DOCUMENT_IMPRIME_ABSENT` (2), `DUPLICATA_NON_CONTIGU` |
| miroirs JET | chaque enregistrement métier a son événement miroir et réciproquement (INV-INALT-04) | `MIROIR_ABSENT`, `MIROIR_ORPHELIN` |
| `REFERENTIEL_PUBLIE` / `REFERENTIEL_APPLIQUE` | hash du jeu recalculé (manifeste + versions), publication présente (D-CAT-20) | `REFERENTIEL_JEU_INCOHERENT`, `REFERENTIEL_INCOHERENT`, `REFERENTIEL_PUBLICATION_ABSENTE` (2), `REFERENTIEL_JEU_ABSENT` (2) |
| `ACCUSE_RECEPTION` | canon valide, position accusée inférieure ou égale à la tête de la source | `ACCUSE_INCOHERENT`, `ACCUSE_AU_DELA_DE_LA_TETE` |
| `ARCHIVE` | manifeste, racine de Merkle des couvertures | `ARCHIVE_INCOHERENTE`, `ARCHIVE_COUVERTURE_ABSENTE` (2) |
| `EXPORT` | canon v1 (`tilo_fiscal::attestation_export`), miroir JET identique (nom, finalité, format, période, SHA-512 du manifeste, auteur), périmètre recoupé avec les chaînes de l'export qui le contient (INV-INALT-10) | `EXPORT_ILLISIBLE`, `EXPORT_INCOHERENT`, `EXPORT_MIROIR_DIVERGENT`, `EXPORT_PERIMETRE_DIVERGENT` |
| `manifeste.json` | SHA-512 et taille de chaque fichier listé, aucun fichier présent hors liste (F-FIS-13) ; le rapport donne le SHA-512 du manifeste, à comparer avec l'enregistrement `EXPORT` | `MANIFESTE_EXPORT_DIVERGENT` |

(2) = anomalie de gravité « incomplet » (code 2) ; les autres sont des anomalies d'intégrité (code 1).
Les pièces (`pieces.jsonl`) sont vérifiées isolément, chacune avec l'état de chaîne tiré de son
en-tête.

### Production de l'export

- Poste : `StoreLocal::exporter_controle` (`tilo-store-local`), en lecture seule ; tête attendue =
  dernier accusé du serveur ; les clés et jeux du référentiel appliqué sont fournis en compléments.
- Serveur : `DepotPg::exporter_et_attester` (`tilo-store-pg`), instantané `REPEATABLE READ` ; tête
  attendue = registre monotone `fiscal.tete_chaine` (ADR 0002) ; `manifeste.json` écrit en dernier,
  puis enregistrement `EXPORT` + miroir JET scellés dans la chaîne serveur (une transaction).
  L'export N ne contient pas sa propre trace : il est attesté par les exports suivants et l'archive.
  `DepotPg::exporter_controle` seul reste réservé au diagnostic interne (export temporaire).
- Les deux écrivent avec `tilo_fiscal::export` et ne remplacent jamais un fichier existant.

La vérification ne s'arrête pas à la première anomalie : elle se resynchronise sur l'enregistrement
lu et continue. Aucune correction n'est jamais faite.

## Interpréter le rapport

Rapport texte (un octet modifié dans le montant du ticket `seq 4`, hashes abrégés) :

```text
tilo-verify 0.1.0 — vérification d'intégrité des chaînes fiscales
Signatures vérifiées par : aws-lc-rs ET RustCrypto (accord des deux exigé) ; ML-DSA-87 (0x0101) et ECDSA P-384 (0x0201)
Politiques connues : POL-FR-2027-1, POL-FR-ECOLE-2027-1
Clés publiques du trousseau : 2

Source P-E01-P03 (départ : genèse)
  Enregistrements examinés : 5
  Tête recalculée : seq 5, hash b7c23322…
  Tête attendue : seq 5, hash b7c23322…
  Résultat : 7 ANOMALIE(S)
    - seq 4 (export/donnees/enregistrements.jsonl, ligne 4) [INV-INALT-01] HASH_INCORRECT : hash recalculé différent du hash stocké (altération)
    - seq 4 (…, ligne 4) [LEG-SECU (ADR 0001, MS § 4.5)] SIGNATURE_INVALIDE : signature n° 0 invalide (0x0101 (ML-DSA-87), clé 59fd4b2e2fb9a439) : signature invalide (aws-lc-rs)
    - seq 4 (…, ligne 4) [LEG-SECU (ADR 0001, MS § 4.5)] SIGNATURE_INVALIDE : signature n° 1 invalide (0x0201 (ECDSA-P384-SHA384), …)
    - seq 4 (…, ligne 4) [LEG-SECU (ADR 0001, MS § 4.5)] SIGNATURE_MANQUANTE : signature exigée 0x0101 (ML-DSA-87) absente ou invalide
    - seq 4 (…, ligne 4) [LEG-SECU (ADR 0001, MS § 4.5)] SIGNATURE_MANQUANTE : signature exigée 0x0201 (ECDSA-P384-SHA384) absente ou invalide
    - seq 5 (…, ligne 5) [INV-INALT-03] CHAINAGE_ROMPU : prev_hash différent du hash de l'enregistrement précédent (chaînage rompu)
    - seq 5 (…, ligne 5) [INV-INALT-03] PREV_TYPE_HASH_INCORRECT : prev_type_hash incohérent pour le type TICKET

Avertissements :
  - origine des clés non établie : le trousseau fourni n'est pas rattaché à une racine de confiance externe (PKI non vérifiée par cette version)

RÉSULTAT GLOBAL : ANOMALIES DÉTECTÉES (7)
```

- Chaque anomalie donne la position (`seq`, fichier, ligne), l'exigence concernée, un code stable et
  une description. « fin de chaîne » désigne une anomalie constatée après le dernier enregistrement
  (troncature).
- Une seule falsification produit souvent plusieurs anomalies liées : un octet modifié dans un
  ticket donne `HASH_INCORRECT`, des signatures invalides (elles portent sur le hash recalculé) et un
  chaînage rompu sur l'enregistrement suivant (son `prev_hash` désigne le hash d'origine) ;
  une suppression donne `SEQUENCE_NON_CONTIGUE` + `CHAINAGE_ROMPU` (+ `NUM_DOC_NON_CONTIGU`).
- **Sans tête attendue**, la suppression des derniers enregistrements d'une source n'est pas
  détectable : le rapport le signale en avertissement. Fournir `--tete` (ou `tete_attendue`) et
  `--exiger-tete` lors d'un contrôle.
- Les avertissements seuls donnent le code 3.
- `--json` produit la même information : `verdict` (`INTEGRE` / `ANOMALIES` / `INCOMPLET` /
  `AVEC_AVERTISSEMENTS`), `code_sortie`, `nb_anomalies`, `controles_par_type`, `pieces`,
  `sources[]` (`source_id`, `nb_enregistrements`, `tete`, `tete_attendue`, `anomalies[]` avec
  `code`, `invariant`, `message`, `index`, `seq`, `position`), `anomalies_generales[]`,
  `avertissements[]`.

## Limites de cette version (MVP)

- Archives : pas de recoupement des index CSV avec les JSONL ; totaux de contrôle du manifeste
  non recalculés ; une seconde archive d'exercice, qui contient des enregistrements `ARCHIVE`
  antérieurs, signale `ARCHIVE_COUVERTURE_ABSENTE` (code 2) pour la couverture de l'archive
  précédente (contrôle existant de `tilo_fiscal::controle`, à adapter).
- Horodatage RFC 3161 : chaîne de certificats de la TSA, liste de confiance eIDAS, LCR et OCSP non
  validées ; l'origine du jeton repose sur `--tsa-certificat`. Pas d'Evidence Record RFC 4998
  (structure préparée dans `tilo-archivage`, sans encodage DER).
- Arbre de Merkle : seule la racine d'archive des enregistrements `ARCHIVE` est recalculée ; pas
  de preuves d'inclusion.
- **Pas de PKI** : le trousseau est une liste de clés publiques ; pas de certificats, de chaîne de
  confiance, de validité à date ni de révocation. Le rapport le signale (« origine des clés non
  établie »).
- Les accusés détenus par le poste ne sont pas exportés (seuls ceux de la chaîne serveur le sont).
- Export serveur d'une chaîne partiellement purgée (segment de reprise) non pris en charge.
- `sources.json`, `trousseau.json` et le format des politiques sont **propres à l'outil** ; ils
  seront remplacés par la lecture du manifeste (`couverture`, `prev_hash_entree`), de `pki/` et des
  politiques signées de l'archive.
- Le format `TILO-VERIFY-ANCRE/1` est provisoire, en attendant la PKI.
- La ligne JSONL elle-même n'est pas contrôlée comme JCS (seul le canon l'est).
- Le rapport ne porte pas encore le hash de build de l'outil ni son propre SHA-512.
