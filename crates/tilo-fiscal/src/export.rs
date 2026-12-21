// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Écriture du format d'entrée de `tilo-verify` (export de contrôle, archivage.md § 5.4 et
//! README de `tools/tilo-verify`) : fonctions **pures** qui rendent le texte de chaque fichier,
//! partagées par le poste (`tilo-store-local`) et le serveur (`tilo-store-pg`), qui se chargent
//! seuls de l'écriture sur disque (crate sans I/O).
//!
//! Fichiers produits (répertoire d'export) :
//! - `donnees/enregistrements.jsonl` et `donnees/signatures.jsonl` : chaînes complètes ;
//! - `donnees/pieces.jsonl` et `donnees/pieces-signatures.jsonl` : enregistrements isolés
//!   d'autres chaînes, cités par l'export (publication `REFERENTIEL_PUBLIE` du serveur…) ;
//! - `referentiel/jeux.jsonl` : jeux de référentiel (manifeste et canons des versions) ;
//! - `sources.json` (`TILO-VERIFY-SOURCES/1`), `trousseau.json` (`TILO-VERIFY-TROUSSEAU/1`) ;
//! - `manifeste.json` (`TILO-VERIFY-MANIFESTE/1`) : SHA-512 et taille de chacun des fichiers
//!   précédents ; son propre SHA-512 est inscrit dans l'enregistrement fiscal `EXPORT` qui atteste
//!   l'export ([`crate::attestation_export`]).
//!
//! Le canon est recopié **octet pour octet** dans la ligne (c'est le flux haché et signé,
//! LEG-ARCH-02) ; le reste de la ligne est du JSON canonique (clés triées, RFC 8785 restreint).
//! Hashes et identifiants de clé en hexadécimal minuscule, octets en base64 standard.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::canon;
use crate::chaine::{EnregistrementScelle, ParametresGenese};
use crate::hachage::Empreinte512;
use crate::numerotation::{Seq, SourceId};
use crate::signature::KeyId;
use crate::trousseau::CleVerification;

/// Format du fichier des sources.
pub const FORMAT_SOURCES: &str = "TILO-VERIFY-SOURCES/1";
/// Format du trousseau de clés publiques.
pub const FORMAT_TROUSSEAU: &str = "TILO-VERIFY-TROUSSEAU/1";
/// Format du fichier d'ancres de confiance (empreintes de clés connues hors export).
pub const FORMAT_ANCRE: &str = "TILO-VERIFY-ANCRE/1";
/// Format du manifeste d'un export (liste des fichiers et de leur SHA-512).
pub const FORMAT_MANIFESTE: &str = "TILO-VERIFY-MANIFESTE/1";
/// Format et version d'un export de contrôle au format d'entrée de `tilo-verify`, inscrit dans
/// l'enregistrement `EXPORT`.
pub const FORMAT_EXPORT: &str = "TILO-VERIFY-EXPORT/1";

/// Chemins relatifs des fichiers d'un export de contrôle.
pub mod chemins {
    /// Enregistrements des chaînes complètes.
    pub const ENREGISTREMENTS: &str = "donnees/enregistrements.jsonl";
    /// Signatures des chaînes complètes.
    pub const SIGNATURES: &str = "donnees/signatures.jsonl";
    /// Pièces isolées (enregistrements d'autres chaînes cités par l'export).
    pub const PIECES: &str = "donnees/pieces.jsonl";
    /// Signatures des pièces isolées.
    pub const PIECES_SIGNATURES: &str = "donnees/pieces-signatures.jsonl";
    /// Jeux de référentiel.
    pub const JEUX: &str = "referentiel/jeux.jsonl";
    /// Déclaration des sources.
    pub const SOURCES: &str = "sources.json";
    /// Trousseau de clés publiques.
    pub const TROUSSEAU: &str = "trousseau.json";
    /// Manifeste de l'export (SHA-512 de chaque fichier).
    pub const MANIFESTE: &str = "manifeste.json";
}

/// Erreur de mise en forme d'un export.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurExport {
    /// Canon stocké qui n'est pas du JSON canonique (base altérée : l'export est refusé).
    #[error("export : canon de {source_id} seq {seq} non canonique")]
    CanonInvalide {
        /// Source.
        source_id: String,
        /// Position.
        seq: u64,
    },
    /// Manifeste d'export invalide.
    #[error("manifeste d'export : {0}")]
    Manifeste(String),
}

/// Valeur JSON minimale de l'export. Les objets ont des clés ASCII, triées par `BTreeMap` : l'ordre
/// est celui de RFC 8785. (L'encodeur canonique des canons borne les chaînes à 4 096 caractères,
/// trop peu pour une signature ML-DSA-87 en base64 : d'où ce rédacteur dédié.)
enum Json<'a> {
    Entier(u64),
    Texte(String),
    Tableau(Vec<Json<'a>>),
    Objet(BTreeMap<&'static str, Json<'a>>),
    /// JSON déjà canonique, recopié tel quel (canon d'un enregistrement).
    Brut(&'a str),
}

fn objet<'a>(paires: impl IntoIterator<Item = (&'static str, Json<'a>)>) -> Json<'a> {
    Json::Objet(paires.into_iter().collect())
}

fn texte(t: &str) -> Json<'static> {
    Json::Texte(t.to_owned())
}

fn ecrire(sortie: &mut String, v: &Json<'_>) {
    match v {
        Json::Entier(n) => sortie.push_str(&n.to_string()),
        Json::Texte(t) => {
            sortie.push('"');
            for c in t.chars() {
                match c {
                    '"' => sortie.push_str("\\\""),
                    '\\' => sortie.push_str("\\\\"),
                    '\n' => sortie.push_str("\\n"),
                    '\r' => sortie.push_str("\\r"),
                    '\t' => sortie.push_str("\\t"),
                    c if u32::from(c) < 0x20 => {
                        sortie.push_str(&format!("\\u{:04x}", u32::from(c)))
                    }
                    c => sortie.push(c),
                }
            }
            sortie.push('"');
        }
        Json::Tableau(l) => {
            sortie.push('[');
            for (i, x) in l.iter().enumerate() {
                if i > 0 {
                    sortie.push(',');
                }
                ecrire(sortie, x);
            }
            sortie.push(']');
        }
        Json::Objet(o) => {
            sortie.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    sortie.push(',');
                }
                ecrire(sortie, &Json::Texte((*k).to_owned()));
                sortie.push(':');
                ecrire(sortie, x);
            }
            sortie.push('}');
        }
        Json::Brut(b) => sortie.push_str(b),
    }
}

fn encoder(v: &Json<'_>) -> String {
    let mut s = String::new();
    ecrire(&mut s, v);
    s
}

fn hex(h: &Empreinte512) -> Json<'static> {
    Json::Texte(h.en_hex())
}

fn key_id_hex(k: &KeyId) -> Json<'static> {
    let mut t = String::with_capacity(128);
    for b in k.octets() {
        t.push_str(&format!("{b:02x}"));
    }
    Json::Texte(t)
}

/// Ligne `enregistrements.jsonl` (ou `pieces.jsonl`) d'un enregistrement scellé, sans fin de
/// ligne. Le canon est inséré tel quel après contrôle de sa forme canonique.
pub fn ligne_enregistrement(e: &EnregistrementScelle) -> Result<String, ErreurExport> {
    let h = &e.en_tete;
    // Le canon doit être du JSON canonique (sinon la ligne serait illisible ou ambiguë).
    let recode = canon::decoder(&e.canon)
        .ok()
        .and_then(|v| canon::encoder(&v).ok());
    let texte_canon = match (recode, core::str::from_utf8(&e.canon)) {
        (Some(r), Ok(t)) if r == e.canon => t,
        _ => {
            return Err(ErreurExport::CanonInvalide {
                source_id: h.source_id.as_str().to_owned(),
                seq: h.seq.get(),
            });
        }
    };
    let mut champs = vec![
        ("canon", Json::Brut(texte_canon)),
        ("canon_v", Json::Entier(u64::from(h.canon_v))),
        ("hash", hex(&e.hash)),
        ("hash_alg", Json::Entier(u64::from(h.hash_alg.code()))),
        ("num_doc", Json::Entier(h.num_doc.get())),
        ("politique_id", texte(h.politique_id.as_str())),
        ("prev_hash", hex(&h.prev_hash)),
        ("seq", Json::Entier(h.seq.get())),
        ("source_id", texte(h.source_id.as_str())),
        ("type_enr", texte(h.type_enr.as_str())),
    ];
    if let Some(p) = &h.prev_type_hash {
        champs.push(("prev_type_hash", hex(p)));
    }
    Ok(encoder(&objet(champs)))
}

/// Lignes `signatures.jsonl` d'un enregistrement (une par signature, rang = indice).
#[must_use]
pub fn lignes_signatures(e: &EnregistrementScelle) -> Vec<String> {
    let h = &e.en_tete;
    e.signatures
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            encoder(&objet([
                ("alg_id", Json::Entier(u64::from(s.alg_id.code()))),
                ("idx", Json::Entier(u64::try_from(idx).unwrap_or(u64::MAX))),
                ("key_id", key_id_hex(&s.key_id)),
                ("role", texte(s.role.code())),
                ("seq", Json::Entier(h.seq.get())),
                ("source_id", texte(h.source_id.as_str())),
                ("valeur", Json::Texte(STANDARD.encode(&s.valeur))),
            ]))
        })
        .collect()
}

/// Texte JSONL (lignes terminées par LF) d'une suite d'enregistrements et de leurs signatures :
/// `(enregistrements, signatures)`.
pub fn jsonl(enregistrements: &[EnregistrementScelle]) -> Result<(String, String), ErreurExport> {
    let mut e = String::new();
    let mut s = String::new();
    for enr in enregistrements {
        e.push_str(&ligne_enregistrement(enr)?);
        e.push('\n');
        for l in lignes_signatures(enr) {
            s.push_str(&l);
            s.push('\n');
        }
    }
    Ok((e, s))
}

/// Déclaration d'une source dans `sources.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceExportee {
    /// Source.
    pub source_id: SourceId,
    /// Genèse (MS § 4.3).
    pub genese: Empreinte512,
    /// Paramètres de la genèse, s'ils sont connus (la genèse est alors recalculée par l'outil).
    pub parametres: Option<ParametresGenese>,
    /// Tête attendue **indépendante** de la chaîne exportée (dernier accusé du serveur, registre
    /// monotone), pour détecter une troncature (INV-INALT-10).
    pub tete_attendue: Option<(Seq, Empreinte512)>,
}

/// Contenu de `sources.json` (`TILO-VERIFY-SOURCES/1`), sources triées par identifiant.
#[must_use]
pub fn document_sources(sources: &[SourceExportee]) -> String {
    let mut tri: Vec<&SourceExportee> = sources.iter().collect();
    tri.sort_by(|a, b| a.source_id.as_str().cmp(b.source_id.as_str()));
    let liste = tri
        .into_iter()
        .map(|s| {
            let mut champs = vec![
                ("source_id", texte(s.source_id.as_str())),
                ("genese", hex(&s.genese)),
            ];
            if let Some(p) = &s.parametres {
                let mut g = vec![
                    ("siren", texte(p.siren.as_str())),
                    ("key_id_pq", key_id_hex(&p.key_id_pq)),
                    ("key_id_cl", key_id_hex(&p.key_id_cl)),
                ];
                if let Some(t) = &p.tete_source_precedente {
                    g.push(("tete_source_precedente", hex(t)));
                }
                champs.push(("genese_parametres", objet(g)));
            }
            if let Some((seq, hash)) = &s.tete_attendue {
                champs.push((
                    "tete_attendue",
                    objet([("seq", Json::Entier(seq.get())), ("hash", hex(hash))]),
                ));
            }
            objet(champs)
        })
        .collect();
    let mut t = encoder(&objet([
        ("format", texte(FORMAT_SOURCES)),
        ("sources", Json::Tableau(liste)),
    ]));
    t.push('\n');
    t
}

/// Contenu de `trousseau.json` (`TILO-VERIFY-TROUSSEAU/1`), clés triées par `key_id`, sans
/// doublon.
#[must_use]
pub fn document_trousseau(cles: &[CleVerification]) -> String {
    let mut tri: Vec<&CleVerification> = cles.iter().collect();
    tri.sort_by(|a, b| a.key_id().octets().cmp(b.key_id().octets()));
    tri.dedup_by(|a, b| a.key_id() == b.key_id());
    let liste = tri
        .into_iter()
        .map(|c| {
            let mut champs = vec![
                ("alg_id", Json::Entier(u64::from(c.alg_id().code()))),
                ("key_id", key_id_hex(c.key_id())),
                ("spki_der", Json::Texte(STANDARD.encode(c.spki_der()))),
            ];
            if let Some(s) = c.source_id() {
                champs.push(("source_id", texte(s.as_str())));
            }
            objet(champs)
        })
        .collect();
    let mut t = encoder(&objet([
        ("format", texte(FORMAT_TROUSSEAU)),
        ("cles", Json::Tableau(liste)),
    ]));
    t.push('\n');
    t
}

/// Contenu d'un fichier d'ancres (`TILO-VERIFY-ANCRE/1`) : empreintes des clés publiques connues
/// **hors export** (registre d'enrôlement, certificat), à remettre au contrôleur séparément
/// (archivage.md § 14.1, « ancres de confiance externes »).
#[must_use]
pub fn document_ancre(key_ids: &[KeyId]) -> String {
    let mut tri: Vec<&KeyId> = key_ids.iter().collect();
    tri.sort_by(|a, b| a.octets().cmp(b.octets()));
    tri.dedup();
    let mut t = encoder(&objet([
        ("format", texte(FORMAT_ANCRE)),
        (
            "key_ids",
            Json::Tableau(tri.into_iter().map(key_id_hex).collect()),
        ),
    ]));
    t.push('\n');
    t
}

/// Fichier listé par le manifeste d'un export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FichierManifeste {
    /// Chemin relatif (séparateur `/`, sans `..` ni chemin absolu).
    pub chemin: String,
    /// SHA-512 du contenu.
    pub sha512: Empreinte512,
    /// Taille en octets.
    pub taille: u64,
}

fn chemin_relatif_valide(chemin: &str) -> bool {
    !chemin.is_empty()
        && chemin.len() <= 255
        && chemin.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
        && !chemin.starts_with('/')
        && chemin
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != "..")
        && chemin != chemins::MANIFESTE
}

/// Contenu de `manifeste.json` (`TILO-VERIFY-MANIFESTE/1`) : JSON canonique suivi d'un LF, fichiers
/// triés par chemin, sans doublon ; le manifeste ne se liste pas lui-même.
pub fn document_manifeste(fichiers: &[FichierManifeste]) -> Result<Vec<u8>, ErreurExport> {
    let mut tri: Vec<&FichierManifeste> = fichiers.iter().collect();
    tri.sort_by(|a, b| a.chemin.cmp(&b.chemin));
    let unique = tri
        .windows(2)
        .all(|p| matches!(p, [a, b] if a.chemin != b.chemin));
    if tri.is_empty() || !unique || !tri.iter().all(|f| chemin_relatif_valide(&f.chemin)) {
        return Err(ErreurExport::Manifeste(
            "fichiers absents, en double ou chemin invalide".to_owned(),
        ));
    }
    let liste = tri
        .into_iter()
        .map(|f| {
            canon::ValeurCanonique::objet([
                ("chemin", canon::ValeurCanonique::chaine(&f.chemin)),
                ("sha512", canon::ValeurCanonique::chaine(&f.sha512.en_hex())),
                (
                    "taille",
                    canon::ValeurCanonique::Entier(i64::try_from(f.taille).unwrap_or(i64::MAX)),
                ),
            ])
        })
        .collect();
    let mut octets = canon::encoder(&canon::ValeurCanonique::objet([
        ("format", canon::ValeurCanonique::chaine(FORMAT_MANIFESTE)),
        ("fichiers", canon::ValeurCanonique::Tableau(liste)),
    ]))
    .map_err(|e| ErreurExport::Manifeste(e.to_string()))?;
    octets.push(b'\n');
    Ok(octets)
}

/// Relit un manifeste d'export (strict : forme canonique, format, champs, ordre, chemins).
pub fn lire_manifeste(octets: &[u8]) -> Result<Vec<FichierManifeste>, ErreurExport> {
    let erreur = |t: &str| ErreurExport::Manifeste(t.to_owned());
    let corps = octets
        .strip_suffix(b"\n")
        .ok_or_else(|| erreur("fin de ligne finale absente"))?;
    let valeur = canon::decoder(corps).map_err(|e| ErreurExport::Manifeste(e.to_string()))?;
    let racine = valeur.en_objet().ok_or_else(|| erreur("objet attendu"))?;
    if racine.len() != 2
        || racine
            .get("format")
            .and_then(canon::ValeurCanonique::en_chaine)
            != Some(FORMAT_MANIFESTE)
    {
        return Err(erreur("format ou champs inattendus"));
    }
    let Some(canon::ValeurCanonique::Tableau(liste)) = racine.get("fichiers") else {
        return Err(erreur("tableau fichiers attendu"));
    };
    let mut fichiers = Vec::with_capacity(liste.len());
    for v in liste {
        let o = v
            .en_objet()
            .filter(|o| o.len() == 3)
            .ok_or_else(|| erreur("fichier : objet à trois champs attendu"))?;
        let chemin = o
            .get("chemin")
            .and_then(canon::ValeurCanonique::en_chaine)
            .ok_or_else(|| erreur("chemin attendu"))?;
        let sha512 = o
            .get("sha512")
            .and_then(canon::ValeurCanonique::en_chaine)
            .and_then(|h| Empreinte512::depuis_hex(h).ok())
            .ok_or_else(|| erreur("sha512 attendu"))?;
        let taille = o
            .get("taille")
            .and_then(canon::ValeurCanonique::en_entier)
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| erreur("taille attendue"))?;
        fichiers.push(FichierManifeste {
            chemin: chemin.to_owned(),
            sha512,
            taille,
        });
    }
    // Le ré-encodage doit redonner les mêmes octets (ordre, unicité, chemins).
    if document_manifeste(&fichiers)? != octets {
        return Err(erreur("manifeste non canonique (ordre, doublon ou chemin)"));
    }
    Ok(fichiers)
}

/// Jeu de référentiel exporté : manifeste canonique et canons de ses versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JeuExporte {
    /// Racine du jeu (`jeu_hash`).
    pub jeu_hash: Empreinte512,
    /// Manifeste canonique (`REF_MANIFESTE`).
    pub manifeste: Vec<u8>,
    /// Canons des versions, par (domaine, objet, version).
    pub versions: BTreeMap<(String, String, u32), Vec<u8>>,
}

/// Ligne `referentiel/jeux.jsonl` d'un jeu, sans fin de ligne.
#[must_use]
pub fn ligne_jeu(j: &JeuExporte) -> String {
    let versions = j
        .versions
        .iter()
        .map(|((domaine, objet_id, version), canon)| {
            objet([
                ("domaine", texte(domaine)),
                ("objet_id", texte(objet_id)),
                ("version", Json::Entier(u64::from(*version))),
                ("canon", Json::Texte(STANDARD.encode(canon))),
            ])
        })
        .collect();
    encoder(&objet([
        ("jeu_hash", hex(&j.jeu_hash)),
        ("manifeste", Json::Texte(STANDARD.encode(&j.manifeste))),
        ("versions", Json::Tableau(versions)),
    ]))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::chaine::EtatChaine;
    use crate::numerotation::TypeEnr;
    use crate::politique::PolitiqueVerification;
    use crate::signature::{Signataire, SignataireEcdsaP384, SignataireMlDsa87};

    #[test]
    fn ligne_canonique_et_canon_recopie() {
        let source = SourceId::nouveau("P-E01-P03").unwrap();
        let etat = EtatChaine::depuis_genese(source, crate::hachage::sha512(b"genese"));
        let pq = SignataireMlDsa87::generer().unwrap();
        let cl = SignataireEcdsaP384::generer().unwrap();
        let signataires: [&dyn Signataire; 2] = [&pq, &cl];
        let canon = br#"{"t":"TEST","v":1}"#.to_vec();
        let e = etat
            .sceller(
                TypeEnr::nouveau("TEST").unwrap(),
                canon,
                &PolitiqueVerification::pol_fr_2027_1(),
                &signataires,
            )
            .unwrap();
        let l = ligne_enregistrement(&e).unwrap();
        assert!(l.starts_with(r#"{"canon":{"t":"TEST","v":1},"canon_v":1,"hash":""#));
        assert!(!l.contains("prev_type_hash"));
        assert_eq!(lignes_signatures(&e).len(), 2);
        assert_eq!(encoder(&texte("a\"b\\c\u{1}")), r#""a\"b\\c\u0001""#);
        // Un canon non canonique est refusé.
        let mut faux = e.clone();
        faux.canon = br#"{"v":1,"t":"TEST"}"#.to_vec();
        assert!(ligne_enregistrement(&faux).is_err());
    }

    #[test]
    fn manifeste_aller_retour_et_refus() {
        let f = |c: &str| FichierManifeste {
            chemin: c.to_owned(),
            sha512: crate::hachage::sha512(c.as_bytes()),
            taille: 3,
        };
        let m = document_manifeste(&[f("sources.json"), f("donnees/signatures.jsonl")]).unwrap();
        let relu = lire_manifeste(&m).unwrap();
        assert_eq!(relu.len(), 2);
        assert_eq!(relu.first().unwrap().chemin, "donnees/signatures.jsonl");
        assert!(document_manifeste(&[f("../x")]).is_err());
        assert!(document_manifeste(&[f("manifeste.json")]).is_err());
        assert!(document_manifeste(&[f("a"), f("a")]).is_err());
        assert!(document_manifeste(&[]).is_err());
        let mut altere = m.clone();
        altere.pop();
        assert!(lire_manifeste(&altere).is_err());
    }
}
