// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Scellement d'une archive `FR-TILO-ARCHIVE/1` (AR § 9), **sans I/O** :
//!
//! - [`tbs_manifeste`] et [`tbs_archive`] : messages signés (TBS) du manifeste et du fichier ZIP
//!   complet, encadrés comme le TBS d'enregistrement (MS § 4.2, § 4.3) :
//!
//! ```text
//! TBS_manifeste(alg) = "FR-TILO/MANIFESTE/1\0" ‖ be16(alg_id) ‖ lv16(key_id) ‖ be16(hash_alg = 1)
//!                    ‖ lv16(SHA-512(manifeste.json))
//! TBS_archive(alg)   = "FR-TILO/ARCHIVE/1\0" ‖ be16(alg_id) ‖ lv16(key_id) ‖ be16(hash_alg = 1)
//!                    ‖ lv16(nom_fichier) ‖ be64(taille) ‖ lv16(SHA-512(ZIP)) ‖ lv16(SHA-512(manifeste.json))
//! ```
//!
//! - [`SignatureManifeste`] : signature détachée du manifeste, fichier `manifeste.sig.json` du ZIP
//!   (format `FR-TILO-SIGNATURE-MANIFESTE/1`, JSON canonique) ;
//! - [`Sceau`] : sceau externe `<nom>.zip.sig` (format `FR-TILO-SCEAU/1`, AR § 9.3).
//!
//! Les deux documents portent **ML-DSA-87 et ECDSA P-384** (ADR 0001) : la vérification exige
//! toutes les signatures obligatoires de la politique déclarée, chacune acceptée par les deux
//! implémentations (`aws-lc-rs` et RustCrypto) quand on passe [`crate::signature::verificateurs_croises`].
//! Mode école : étiquettes `FR-TILO-ECOLE/…` (CLAUDE.md règle 4).
//!
//! Écart assumé avec AR § 9.3 : le sceau ne cite pas l'enregistrement `ARCHIVE` (`SRV-A`), qui est
//! scellé **après** lui et contient le SHA-512 de ses signatures (référence circulaire) ; le lien
//! est porté par l'enregistrement `ARCHIVE` (champ `signatures_sceau`). Exigences : LEG-ARCH-01 à
//! 03, TECH-ARCH-01, CLAUDE.md règle 7.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::canon::{self, ValeurCanonique};
use crate::domaine::{Cadre, Domaine, ErreurCadre, Mode};
use crate::hachage::{AlgoHachage, Empreinte512, sha512};
use crate::numerotation::{PolitiqueId, SourceId};
use crate::politique::RegistrePolitiques;
use crate::schema::{Champs, ErreurSchema, Objet, entier_u64, invalide};
use crate::signature::{AlgId, ErreurSignature, KeyId, Signataire, Verificateur};
use crate::trousseau::Trousseau;

/// Format de `manifeste.sig.json`.
pub const FORMAT_SIGNATURE_MANIFESTE: &str = "FR-TILO-SIGNATURE-MANIFESTE/1";
/// Format du sceau externe `<nom>.zip.sig` (AR § 9.3).
pub const FORMAT_SCEAU: &str = "FR-TILO-SCEAU/1";
/// Nom de l'algorithme d'empreinte inscrit dans les documents (ADR 0001).
pub const HASH_ALG: &str = "SHA-512";

/// Erreurs de scellement et de vérification d'un sceau.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurSceau {
    /// Document mal formé (schéma fermé).
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
    /// Format ou version non pris en charge (code de sortie 4 de `tilo-verify`).
    #[error("format non pris en charge : {0}")]
    Format(String),
    /// Cadre TBS impossible à construire.
    #[error(transparent)]
    Cadre(#[from] ErreurCadre),
    /// Échec d'une signature.
    #[error(transparent)]
    Signature(#[from] ErreurSignature),
    /// Vérification refusée (signature invalide, clé inconnue, algorithme manquant…).
    #[error("{0}")]
    Invalide(String),
}

fn cadre_commun(
    domaine: Domaine,
    mode: Mode,
    alg_id: AlgId,
    key_id: &KeyId,
) -> Result<Cadre, ErreurCadre> {
    let mut cadre = Cadre::nouveau(domaine, mode);
    cadre
        .be16(alg_id.code())
        .lv16(key_id.octets())?
        .be16(AlgoHachage::SHA512.code());
    Ok(cadre)
}

/// TBS du manifeste (AR § 9.2).
pub fn tbs_manifeste(
    mode: Mode,
    alg_id: AlgId,
    key_id: &KeyId,
    manifeste_sha512: &Empreinte512,
) -> Result<Vec<u8>, ErreurCadre> {
    let mut cadre = cadre_commun(Domaine::Manifeste, mode, alg_id, key_id)?;
    cadre.lv16(manifeste_sha512.octets())?;
    Ok(cadre.fin())
}

/// TBS du fichier ZIP complet (AR § 9.2).
pub fn tbs_archive(
    mode: Mode,
    alg_id: AlgId,
    key_id: &KeyId,
    nom: &str,
    taille: u64,
    zip_sha512: &Empreinte512,
    manifeste_sha512: &Empreinte512,
) -> Result<Vec<u8>, ErreurCadre> {
    let mut cadre = cadre_commun(Domaine::Archive, mode, alg_id, key_id)?;
    cadre
        .lv16(nom.as_bytes())?
        .be64(taille)
        .lv16(zip_sha512.octets())?
        .lv16(manifeste_sha512.octets())?;
    Ok(cadre.fin())
}

/// Une signature détachée (algorithme, clé, valeur brute).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureDetachee {
    /// Algorithme (`0x0101` ML-DSA-87, `0x0201` ECDSA P-384 r‖s).
    pub alg_id: AlgId,
    /// Identifiant de la clé (SHA-512 du SPKI).
    pub key_id: KeyId,
    /// Valeur de la signature.
    pub valeur: Vec<u8>,
}

/// Longueur maximale d'un segment base64 (limite des chaînes du canon, MS § 4.1).
pub const SEGMENT_BASE64: usize = 4096;

/// Valeur binaire en base64 standard, découpée en segments de [`SEGMENT_BASE64`] caractères au
/// plus (une signature ML-DSA-87 fait 6 172 caractères en base64).
fn valeur_segmentee(octets: &[u8]) -> ValeurCanonique {
    let texte = STANDARD.encode(octets);
    ValeurCanonique::Tableau(
        texte
            .as_bytes()
            .chunks(SEGMENT_BASE64)
            .map(|c| ValeurCanonique::chaine(&String::from_utf8_lossy(c)))
            .collect(),
    )
}

impl SignatureDetachee {
    fn valeur_canonique(&self) -> ValeurCanonique {
        Objet::new()
            .ent("alg_id", i64::from(self.alg_id.code()))
            .ch("alg", self.alg_id.nom())
            .ch(
                "key_id",
                &Empreinte512::depuis_octets(*self.key_id.octets()).en_hex(),
            )
            .val("valeur", valeur_segmentee(&self.valeur))
            .fin()
    }

    fn lire(v: ValeurCanonique) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(v, "signatures")?;
        let alg_id = AlgId::depuis_code(c.naturel("alg_id")?);
        let alg = c.chaine("alg")?;
        if alg != alg_id.nom() {
            return Err(invalide("alg", "nom d'algorithme incohérent avec alg_id"));
        }
        let key_id = KeyId::depuis_octets(*c.empreinte("key_id")?.octets());
        let mut base64 = String::new();
        for segment in c.tableau("valeur")? {
            match segment {
                ValeurCanonique::Chaine(s) if !s.is_empty() && s.len() <= SEGMENT_BASE64 => {
                    base64.push_str(&s);
                }
                _ => return Err(invalide("valeur", "segment base64 attendu")),
            }
        }
        let valeur = STANDARD
            .decode(base64)
            .map_err(|e| invalide("valeur", e.to_string()))?;

        c.terminer()?;
        Ok(SignatureDetachee {
            alg_id,
            key_id,
            valeur,
        })
    }

    /// SHA-512 de la valeur (champ `signatures_sceau.valeur_sha512` du canon `ARCHIVE`).
    #[must_use]
    pub fn valeur_sha512(&self) -> Empreinte512 {
        sha512(&self.valeur)
    }
}

fn signer_tous(
    signataires: &[&dyn Signataire],
    tbs: impl Fn(AlgId, &KeyId) -> Result<Vec<u8>, ErreurCadre>,
) -> Result<Vec<SignatureDetachee>, ErreurSceau> {
    let mut signatures = Vec::with_capacity(signataires.len());
    for s in signataires {
        let (alg_id, key_id) = (s.alg_id(), s.key_id());
        let message = tbs(alg_id, &key_id)?;
        signatures.push(SignatureDetachee {
            alg_id,
            key_id,
            valeur: s.signer(&message)?,
        });
    }
    Ok(signatures)
}

/// Paramètres de vérification d'un document de signature.
pub struct ContexteSceau<'a> {
    /// Clés publiques connues.
    pub trousseau: &'a Trousseau,
    /// Source à laquelle les clés doivent être restreintes (`SRV-A`, AR § 9.2).
    pub source: &'a SourceId,
    /// Politiques connues.
    pub politiques: &'a RegistrePolitiques,
    /// Vérificateurs (en pratique : [`crate::signature::verificateurs_croises`]).
    pub verificateurs: &'a [&'a dyn Verificateur],
}

fn verifier_tous(
    cx: &ContexteSceau<'_>,
    mode: Mode,
    politique_id: &PolitiqueId,
    signatures: &[SignatureDetachee],
    tbs: impl Fn(AlgId, &KeyId) -> Result<Vec<u8>, ErreurCadre>,
) -> Result<(), ErreurSceau> {
    let politique = cx
        .politiques
        .obtenir(politique_id)
        .ok_or_else(|| ErreurSceau::Invalide(format!("politique {politique_id} inconnue")))?;
    if politique.ecole() != (mode == Mode::Formation) {
        return Err(ErreurSceau::Invalide(format!(
            "politique {politique_id} incohérente avec le mode {} (CLAUDE.md règle 4)",
            mode.code()
        )));
    }
    let mut valides: Vec<AlgId> = Vec::new();
    for (n, s) in signatures.iter().enumerate() {
        let cle = cx.trousseau.obtenir(&s.key_id).ok_or_else(|| {
            ErreurSceau::Invalide(format!(
                "signature n° {n} : clé {} inconnue",
                s.key_id.court()
            ))
        })?;
        if !cle.autorise(s.alg_id, cx.source) {
            return Err(ErreurSceau::Invalide(format!(
                "signature n° {n} : clé {} non autorisée pour {} ({})",
                s.key_id.court(),
                cx.source,
                s.alg_id
            )));
        }
        if !politique.accepte(s.alg_id) {
            return Err(ErreurSceau::Invalide(format!(
                "signature n° {n} : algorithme {} non accepté par {politique_id}",
                s.alg_id
            )));
        }
        let message = tbs(s.alg_id, &s.key_id)?;
        let mut verifiee = false;
        for v in cx.verificateurs.iter().filter(|v| v.alg_id() == s.alg_id) {
            v.verifier(cle.spki_der(), &message, &s.valeur)
                .map_err(|e| ErreurSceau::Invalide(format!("signature n° {n} invalide : {e}")))?;
            verifiee = true;
        }
        if !verifiee {
            return Err(ErreurSceau::Invalide(format!(
                "signature n° {n} : aucun vérificateur pour {}",
                s.alg_id
            )));
        }
        valides.push(s.alg_id);
    }
    for alg in politique.algs_obligatoires() {
        if !valides.contains(alg) {
            return Err(ErreurSceau::Invalide(format!(
                "signature exigée {alg} absente (ADR 0001 : ML-DSA-87 et ECDSA P-384)"
            )));
        }
    }
    Ok(())
}

/// Le document relu doit être exactement sa forme canonique (segmentation base64 comprise).
fn exiger_forme_normale(lu: &[u8], recode: &[u8]) -> Result<(), ErreurSceau> {
    if lu == recode {
        Ok(())
    } else {
        Err(ErreurSceau::Invalide(
            "document non canonique (JCS, segments base64 pleins)".to_owned(),
        ))
    }
}

fn mode_valeur(mode: Mode) -> &'static str {
    mode.code()
}

fn lire_mode(c: &mut Champs) -> Result<Mode, ErreurSchema> {
    let texte = c.chaine("mode")?;
    Mode::depuis_code(&texte).ok_or_else(|| invalide("mode", texte))
}

fn lire_signatures(c: &mut Champs) -> Result<Vec<SignatureDetachee>, ErreurSchema> {
    c.tableau("signatures")?
        .into_iter()
        .map(SignatureDetachee::lire)
        .collect()
}

fn lire_format(c: &mut Champs, attendu: &str) -> Result<(), ErreurSceau> {
    let format = c.chaine("format")?;
    if format != attendu {
        return Err(ErreurSceau::Format(format!(
            "{format:?} au lieu de {attendu:?}"
        )));
    }
    if c.chaine("hash_alg")? != HASH_ALG {
        return Err(ErreurSceau::Format("hash_alg : SHA-512 attendu".to_owned()));
    }
    Ok(())
}

// ------------------------------------------------------------------ manifeste.sig.json

/// Signature détachée du manifeste (`manifeste.sig.json`, AR § 9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureManifeste {
    /// Mode (étiquettes de domaine).
    pub mode: Mode,
    /// SHA-512 des octets de `manifeste.json`.
    pub manifeste_sha512: Empreinte512,
    /// Politique de scellement.
    pub politique_id: PolitiqueId,
    /// Signatures (ML-DSA-87 et ECDSA P-384).
    pub signatures: Vec<SignatureDetachee>,
}

impl SignatureManifeste {
    /// Signe les octets du manifeste avec chaque signataire.
    pub fn signer(
        mode: Mode,
        manifeste: &[u8],
        politique_id: PolitiqueId,
        signataires: &[&dyn Signataire],
    ) -> Result<Self, ErreurSceau> {
        let empreinte = sha512(manifeste);
        let signatures = signer_tous(signataires, |alg, key| {
            tbs_manifeste(mode, alg, key, &empreinte)
        })?;
        Ok(SignatureManifeste {
            mode,
            manifeste_sha512: empreinte,
            politique_id,
            signatures,
        })
    }

    /// JSON canonique du document.
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurSceau> {
        let v = Objet::new()
            .ch("format", FORMAT_SIGNATURE_MANIFESTE)
            .ch("hash_alg", HASH_ALG)
            .ch("mode", mode_valeur(self.mode))
            .ch("manifeste_sha512", &self.manifeste_sha512.en_hex())
            .ch("politique_id", self.politique_id.as_str())
            .val(
                "signatures",
                ValeurCanonique::Tableau(
                    self.signatures
                        .iter()
                        .map(SignatureDetachee::valeur_canonique)
                        .collect(),
                ),
            )
            .fin();
        Ok(canon::encoder(&v).map_err(ErreurSchema::from)?)
    }

    /// Relit le document (schéma fermé, canon exigé).
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSceau> {
        let mut c = Champs::depuis(
            canon::decoder(octets).map_err(ErreurSchema::from)?,
            "signature_manifeste",
        )?;
        lire_format(&mut c, FORMAT_SIGNATURE_MANIFESTE)?;
        let mode = lire_mode(&mut c)?;
        let manifeste_sha512 = c.empreinte("manifeste_sha512")?;
        let politique_id = PolitiqueId::nouveau(&c.chaine("politique_id")?)
            .map_err(|e| invalide("politique_id", e.to_string()))?;
        let signatures = lire_signatures(&mut c)?;
        c.terminer()?;
        let doc = SignatureManifeste {
            mode,
            manifeste_sha512,
            politique_id,
            signatures,
        };
        exiger_forme_normale(octets, &doc.canoniser()?)?;
        Ok(doc)
    }

    /// Vérifie le document contre les octets du manifeste.
    pub fn verifier(&self, manifeste: &[u8], cx: &ContexteSceau<'_>) -> Result<(), ErreurSceau> {
        if sha512(manifeste) != self.manifeste_sha512 {
            return Err(ErreurSceau::Invalide(
                "SHA-512 du manifeste différent de celui signé".to_owned(),
            ));
        }
        let (mode, empreinte) = (self.mode, self.manifeste_sha512);
        verifier_tous(
            cx,
            mode,
            &self.politique_id,
            &self.signatures,
            |alg, key| tbs_manifeste(mode, alg, key, &empreinte),
        )
    }
}

// ------------------------------------------------------------------ <nom>.zip.sig

/// Sceau externe du fichier ZIP complet (`<nom>.zip.sig`, `FR-TILO-SCEAU/1`, AR § 9.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sceau {
    /// Mode (étiquettes de domaine).
    pub mode: Mode,
    /// Nom du fichier ZIP scellé.
    pub fichier: String,
    /// Taille du ZIP en octets.
    pub taille: u64,
    /// SHA-512 du ZIP.
    pub empreinte: Empreinte512,
    /// SHA-512 du manifeste contenu dans le ZIP.
    pub manifeste_sha512: Empreinte512,
    /// Politique de scellement.
    pub politique_id: PolitiqueId,
    /// Signatures (ML-DSA-87 et ECDSA P-384).
    pub signatures: Vec<SignatureDetachee>,
    /// Jetons d'horodatage RFC 3161 compagnons (noms de fichiers).
    pub horodatages: Vec<String>,
}

impl Sceau {
    /// Signe le ZIP (`TBS_archive`) avec chaque signataire.
    #[allow(clippy::too_many_arguments)]
    pub fn signer(
        mode: Mode,
        fichier: &str,
        taille: u64,
        empreinte: Empreinte512,
        manifeste_sha512: Empreinte512,
        horodatages: Vec<String>,
        politique_id: PolitiqueId,
        signataires: &[&dyn Signataire],
    ) -> Result<Self, ErreurSceau> {
        let signatures = signer_tous(signataires, |alg, key| {
            tbs_archive(
                mode,
                alg,
                key,
                fichier,
                taille,
                &empreinte,
                &manifeste_sha512,
            )
        })?;
        Ok(Sceau {
            mode,
            fichier: fichier.to_owned(),
            taille,
            empreinte,
            manifeste_sha512,
            politique_id,
            signatures,
            horodatages,
        })
    }

    /// JSON canonique du sceau.
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurSceau> {
        let v = Objet::new()
            .ch("format", FORMAT_SCEAU)
            .ch("hash_alg", HASH_ALG)
            .ch("mode", mode_valeur(self.mode))
            .ch("fichier", &self.fichier)
            .val("taille", entier_u64(self.taille))
            .ch("empreinte", &self.empreinte.en_hex())
            .ch("manifeste_sha512", &self.manifeste_sha512.en_hex())
            .ch("politique_id", self.politique_id.as_str())
            .val(
                "signatures",
                ValeurCanonique::Tableau(
                    self.signatures
                        .iter()
                        .map(SignatureDetachee::valeur_canonique)
                        .collect(),
                ),
            )
            .val(
                "horodatages",
                ValeurCanonique::Tableau(
                    self.horodatages
                        .iter()
                        .map(|h| ValeurCanonique::chaine(h))
                        .collect(),
                ),
            )
            .fin();
        Ok(canon::encoder(&v).map_err(ErreurSchema::from)?)
    }

    /// Relit un sceau (schéma fermé, canon exigé).
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSceau> {
        let mut c = Champs::depuis(canon::decoder(octets).map_err(ErreurSchema::from)?, "sceau")?;
        lire_format(&mut c, FORMAT_SCEAU)?;
        let mode = lire_mode(&mut c)?;
        let fichier = c.chaine("fichier")?;
        let taille = c.naturel("taille")?;
        let empreinte = c.empreinte("empreinte")?;
        let manifeste_sha512 = c.empreinte("manifeste_sha512")?;
        let politique_id = PolitiqueId::nouveau(&c.chaine("politique_id")?)
            .map_err(|e| invalide("politique_id", e.to_string()))?;
        let signatures = lire_signatures(&mut c)?;
        let horodatages = c
            .tableau("horodatages")?
            .into_iter()
            .map(|v| match v {
                ValeurCanonique::Chaine(s) => Ok(s),
                _ => Err(invalide("horodatages", "chaîne attendue")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        c.terminer()?;
        let sceau = Sceau {
            mode,
            fichier,
            taille,
            empreinte,
            manifeste_sha512,
            politique_id,
            signatures,
            horodatages,
        };
        exiger_forme_normale(octets, &sceau.canoniser()?)?;
        Ok(sceau)
    }

    /// Vérifie le sceau contre les octets du ZIP.
    pub fn verifier(&self, zip: &[u8], cx: &ContexteSceau<'_>) -> Result<(), ErreurSceau> {
        if u64::try_from(zip.len()).ok() != Some(self.taille) {
            return Err(ErreurSceau::Invalide(
                "taille du ZIP différente de celle scellée".to_owned(),
            ));
        }
        if sha512(zip) != self.empreinte {
            return Err(ErreurSceau::Invalide(
                "SHA-512 du ZIP différent de celui scellé".to_owned(),
            ));
        }
        let mode = self.mode;
        verifier_tous(
            cx,
            mode,
            &self.politique_id,
            &self.signatures,
            |alg, key| {
                tbs_archive(
                    mode,
                    alg,
                    key,
                    &self.fichier,
                    self.taille,
                    &self.empreinte,
                    &self.manifeste_sha512,
                )
            },
        )
    }
}

/// Ligne du fichier compagnon `<nom>.zip.sha512` au format `sha512sum` (AR § 9.3).
#[must_use]
pub fn ligne_sha512sum(nom: &str, empreinte: &Empreinte512) -> String {
    format!("{}  {nom}\n", empreinte.en_hex())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use crate::signature::{SignataireEcdsaP384, SignataireMlDsa87, verificateurs_croises};
    use crate::trousseau::CleVerification;

    struct Banc {
        pq: SignataireMlDsa87,
        cl: SignataireEcdsaP384,
        trousseau: Trousseau,
        source: SourceId,
    }

    fn banc() -> Banc {
        let source = SourceId::nouveau("SRV-A").unwrap();
        let pq = SignataireMlDsa87::generer().unwrap();
        let cl = SignataireEcdsaP384::generer().unwrap();
        let mut trousseau = Trousseau::new();
        trousseau
            .ajouter(CleVerification::depuis_signataire(
                &pq,
                Some(source.clone()),
            ))
            .unwrap();
        trousseau
            .ajouter(CleVerification::depuis_signataire(
                &cl,
                Some(source.clone()),
            ))
            .unwrap();
        Banc {
            pq,
            cl,
            trousseau,
            source,
        }
    }

    fn politique() -> PolitiqueId {
        PolitiqueId::nouveau("POL-FR-2027-1").unwrap()
    }

    #[test]
    fn tbs_encadres_et_distincts() {
        let k = KeyId::depuis_octets([7; 64]);
        let h = sha512(b"manifeste");
        let m = tbs_manifeste(Mode::Reel, AlgId::ML_DSA_87, &k, &h).unwrap();
        assert!(m.starts_with(b"FR-TILO/MANIFESTE/1\0\x01\x01\x00\x40"));
        assert_eq!(m.len(), 20 + 2 + 2 + 64 + 2 + 2 + 64);
        let e = tbs_manifeste(Mode::Formation, AlgId::ML_DSA_87, &k, &h).unwrap();
        assert!(e.starts_with(b"FR-TILO-ECOLE/MANIFESTE/1\0"));
        let z = tbs_archive(Mode::Reel, AlgId::ECDSA_P384_SHA384, &k, "a.zip", 9, &h, &h).unwrap();
        assert!(z.starts_with(b"FR-TILO/ARCHIVE/1\0\x02\x01"));
    }

    #[test]
    fn signature_manifeste_aller_retour_et_falsification() {
        let b = banc();
        let s: [&dyn Signataire; 2] = [&b.pq, &b.cl];
        let manifeste = br#"{"format":"FR-TILO-ARCHIVE"}"#;
        let sig = SignatureManifeste::signer(Mode::Reel, manifeste, politique(), &s).unwrap();
        let octets = sig.canoniser().unwrap();
        let relu = SignatureManifeste::depuis_canon(&octets).unwrap();
        assert_eq!(relu, sig);
        let croises = verificateurs_croises();
        let v: Vec<&dyn Verificateur> = croises.iter().map(|x| x as &dyn Verificateur).collect();
        let politiques = RegistrePolitiques::par_defaut();
        let cx = ContexteSceau {
            trousseau: &b.trousseau,
            source: &b.source,
            politiques: &politiques,
            verificateurs: &v,
        };
        relu.verifier(manifeste, &cx).unwrap();
        assert!(relu.verifier(b"autre", &cx).is_err());
        // Signature P-384 retirée : la politique exige les deux algorithmes (ADR 0001).
        let mut seule = relu.clone();
        seule.signatures.retain(|x| x.alg_id == AlgId::ML_DSA_87);
        assert!(seule.verifier(manifeste, &cx).is_err());
        // Valeur altérée.
        let mut alteree = relu;
        alteree.signatures[0].valeur[10] ^= 1;
        assert!(alteree.verifier(manifeste, &cx).is_err());
        // Clé d'une autre source refusée.
        let autre = SourceId::nouveau("SRV-E01").unwrap();
        let cx2 = ContexteSceau {
            source: &autre,
            ..cx
        };
        assert!(sig.verifier(manifeste, &cx2).is_err());
    }

    #[test]
    fn sceau_aller_retour_et_falsification() {
        let b = banc();
        let s: [&dyn Signataire; 2] = [&b.pq, &b.cl];
        let zip = b"PK\x03\x04 contenu".to_vec();
        let sceau = Sceau::signer(
            Mode::Reel,
            "archive-123456789-2027-A-000001.zip",
            u64::try_from(zip.len()).unwrap(),
            sha512(&zip),
            sha512(b"m"),
            vec!["archive-123456789-2027-A-000001.zip.tsr".to_owned()],
            politique(),
            &s,
        )
        .unwrap();
        let relu = Sceau::depuis_canon(&sceau.canoniser().unwrap()).unwrap();
        assert_eq!(relu, sceau);
        let croises = verificateurs_croises();
        let v: Vec<&dyn Verificateur> = croises.iter().map(|x| x as &dyn Verificateur).collect();
        let politiques = RegistrePolitiques::par_defaut();
        let cx = ContexteSceau {
            trousseau: &b.trousseau,
            source: &b.source,
            politiques: &politiques,
            verificateurs: &v,
        };
        relu.verifier(&zip, &cx).unwrap();
        let mut zip2 = zip.clone();
        zip2[3] ^= 1;
        assert!(relu.verifier(&zip2, &cx).is_err());
        let mut renomme = relu;
        renomme.fichier = "archive-123456789-2027-A-000002.zip".to_owned();
        assert!(renomme.verifier(&zip, &cx).is_err());
    }

    #[test]
    fn format_inconnu_signale() {
        let doc = br#"{"format":"FR-TILO-SCEAU/2","hash_alg":"SHA-512"}"#;
        assert!(matches!(
            Sceau::depuis_canon(doc),
            Err(ErreurSceau::Format(_))
        ));
        assert_eq!(
            ligne_sha512sum("a.zip", &Empreinte512::depuis_octets([0; 64])),
            format!("{}  a.zip\n", "00".repeat(64))
        );
    }
}
