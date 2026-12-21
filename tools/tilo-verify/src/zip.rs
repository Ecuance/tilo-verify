// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Lecture **stricte** du conteneur `FR-TILO-ZIP/1` (archivage.md § 7.3) : ZIP sans compression
//! (méthode 0, STORED), ZIP64 systématique, entrées triées, métadonnées fixes. Lecteur interne
//! minimal, sans dépendance : il refuse tout écart au profil (chemins dangereux, doublons,
//! en-tête local différent du répertoire central, octets non couverts, CRC-32 faux…).
//!
//! Le CRC-32 est une donnée **de structure** du format ZIP, jamais un moyen de preuve : la preuve
//! repose sur le SHA-512 de chaque fichier (manifeste) et sur les signatures (ADR 0001).
//! Les constantes du profil sont publiques : l'écrivain (propriétaire, `tilo-archivage`) les
//! réutilise, ce qui garantit que l'outil de vérification et l'archiveur parlent du même format.

use std::collections::BTreeSet;

/// Signature d'un en-tête local.
pub const SIG_LOCAL: u32 = 0x0403_4b50;
/// Signature d'une entrée du répertoire central.
pub const SIG_CENTRAL: u32 = 0x0201_4b50;
/// Signature de l'enregistrement de fin ZIP64.
pub const SIG_FIN64: u32 = 0x0606_4b50;
/// Signature du localisateur de fin ZIP64.
pub const SIG_LOCALISATEUR64: u32 = 0x0706_4b50;
/// Signature de l'enregistrement de fin classique.
pub const SIG_FIN: u32 = 0x0605_4b50;
/// « Version made by » : Unix, 6.3 (AR § 7.3 règle 4).
pub const VERSION_FAITE_PAR: u16 = 0x033F;
/// « Version needed » : 4.5 (ZIP64).
pub const VERSION_REQUISE: u16 = 45;
/// Drapeaux : bit 11 seulement (noms UTF-8), pas de descripteur de données (bit 3 à 0).
pub const DRAPEAUX: u16 = 0x0800;
/// Heure DOS fixe : 00:00:00.
pub const HEURE_DOS: u16 = 0;
/// Date DOS fixe : 1980-01-01.
pub const DATE_DOS: u16 = 0x0021;
/// Identifiant du champ supplémentaire ZIP64.
pub const EXTRA_ZIP64: u16 = 0x0001;
/// Attributs externes d'un fichier ordinaire (`0o100644 << 16`).
pub const ATTR_FICHIER: u32 = 0o100_644 << 16;
/// Attributs externes d'un binaire de `outils/` (`0o100755 << 16`).
pub const ATTR_EXECUTABLE: u32 = 0o100_755 << 16;
/// Les trois fichiers placés en dernier, dans cet ordre (AR § 7.3 règle 1).
pub const FICHIERS_FINAUX: [&str; 3] = ["manifeste.json", "manifeste.sig.json", "manifeste.tsr"];
/// Taille de l'en-tête local fixe (30 octets) + champ ZIP64 local (20 octets).
pub const TAILLE_LOCAL_FIXE: usize = 30;
/// Taille d'une entrée centrale fixe.
pub const TAILLE_CENTRAL_FIXE: usize = 46;
/// Nombre maximal d'entrées lues (protection du contrôleur).
pub const MAX_ENTREES: usize = 1_000_000;

/// Erreur de lecture ou d'écart au profil `FR-TILO-ZIP/1`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("conteneur non conforme à FR-TILO-ZIP/1 : {0}")]
pub struct ErreurZip(pub String);

fn ecart(detail: impl Into<String>) -> ErreurZip {
    ErreurZip(detail.into())
}

/// Table du CRC-32 IEEE 802.3 (polynôme réfléchi 0xEDB88320). Évaluée à la compilation : un
/// indice hors bornes y serait une erreur de compilation, pas une panique.
#[allow(clippy::indexing_slicing)]
const fn table_crc() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation)]
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static TABLE_CRC: [u32; 256] = table_crc();

/// CRC-32 (champ de structure du format ZIP, **non probant**).
#[must_use]
pub fn crc32(octets: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for b in octets {
        let i = usize::from((c as u8) ^ *b);
        c = TABLE_CRC.get(i).copied().unwrap_or(0) ^ (c >> 8);
    }
    !c
}

/// Chemin admis dans l'archive : relatif, séparateur `/`, ASCII imprimable, sans `.` ni `..`,
/// sans segment vide (donc sans entrée de répertoire).
#[must_use]
pub fn chemin_admis(c: &str) -> bool {
    (1..=255).contains(&c.len())
        && c.bytes().all(|b| b.is_ascii_graphic())
        && !c.starts_with('/')
        && !c.contains('\\')
        && !c.split('/').any(|p| p.is_empty() || p == "." || p == "..")
}

/// Clé de tri des entrées : ordre des octets UTF-8, sauf les trois `manifeste.*` en dernier.
#[must_use]
pub fn cle_tri(chemin: &str) -> (usize, &str) {
    match FICHIERS_FINAUX.iter().position(|f| *f == chemin) {
        Some(i) => (i.saturating_add(1), ""),
        None => (0, chemin),
    }
}

/// Attributs externes attendus pour un chemin.
#[must_use]
pub fn attributs(chemin: &str) -> u32 {
    // Binaires seulement : fichiers placés directement sous `outils/` (les sources embarquées,
    // sous `outils/sources/`, sont des fichiers ordinaires).
    let binaire = chemin
        .strip_prefix("outils/")
        .is_some_and(|n| !n.contains('/') && !n.ends_with(".txt") && !n.contains("SHA512SUMS"));
    if binaire {
        ATTR_EXECUTABLE
    } else {
        ATTR_FICHIER
    }
}

/// Une entrée lue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeZip {
    /// Chemin.
    pub chemin: String,
    /// Contenu.
    pub contenu: Vec<u8>,
}

struct Curseur<'a> {
    octets: &'a [u8],
    pos: usize,
}

impl<'a> Curseur<'a> {
    fn a(octets: &'a [u8], pos: usize) -> Self {
        Curseur { octets, pos }
    }

    fn prendre(&mut self, n: usize) -> Result<&'a [u8], ErreurZip> {
        let fin = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ecart("débordement de position"))?;
        let t = self
            .octets
            .get(self.pos..fin)
            .ok_or_else(|| ecart("structure tronquée"))?;
        self.pos = fin;
        Ok(t)
    }

    fn u16(&mut self) -> Result<u16, ErreurZip> {
        let t = self.prendre(2)?;
        Ok(u16::from_le_bytes([
            t.first().copied().unwrap_or(0),
            t.get(1).copied().unwrap_or(0),
        ]))
    }

    fn u32(&mut self) -> Result<u32, ErreurZip> {
        let t = self.prendre(4)?;
        let mut b = [0u8; 4];
        b.copy_from_slice(t);
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, ErreurZip> {
        let t = self.prendre(8)?;
        let mut b = [0u8; 8];
        b.copy_from_slice(t);
        Ok(u64::from_le_bytes(b))
    }
}

fn exiger(c: bool, detail: impl FnOnce() -> String) -> Result<(), ErreurZip> {
    if c { Ok(()) } else { Err(ecart(detail())) }
}

fn vers_usize(v: u64) -> Result<usize, ErreurZip> {
    usize::try_from(v).map_err(|_| ecart("taille hors de portée"))
}

/// Lit un conteneur `FR-TILO-ZIP/1` complet et contrôle chaque règle du profil. Les entrées sont
/// rendues dans l'ordre du répertoire central (qui est aussi l'ordre des données).
#[allow(clippy::too_many_lines)]
pub fn lire_zip(octets: &[u8]) -> Result<Vec<EntreeZip>, ErreurZip> {
    // Fin classique : 22 octets, commentaire vide (règle 5), en toute fin de fichier.
    let n = octets.len();
    let debut_fin = n
        .checked_sub(22)
        .ok_or_else(|| ecart("fichier trop court"))?;
    let mut c = Curseur::a(octets, debut_fin);
    exiger(c.u32()? == SIG_FIN, || {
        "enregistrement de fin absent (commentaire d'archive interdit)".into()
    })?;
    let (disque, disque_cd) = (c.u16()?, c.u16()?);
    let (nb_disque, nb_total) = (c.u16()?, c.u16()?);
    let (taille_cd32, offset_cd32) = (c.u32()?, c.u32()?);
    let commentaire = c.u16()?;
    exiger(
        disque == 0
            && disque_cd == 0
            && nb_disque == 0xFFFF
            && nb_total == 0xFFFF
            && taille_cd32 == 0xFFFF_FFFF
            && offset_cd32 == 0xFFFF_FFFF
            && commentaire == 0,
        || {
            "enregistrement de fin : champs ZIP64 attendus (0xFFFF / 0xFFFFFFFF), un seul disque, sans commentaire".into()
        },
    )?;
    // Localisateur ZIP64 (20 octets) juste avant.
    let debut_loc = debut_fin
        .checked_sub(20)
        .ok_or_else(|| ecart("localisateur ZIP64 absent"))?;
    let mut c = Curseur::a(octets, debut_loc);
    exiger(c.u32()? == SIG_LOCALISATEUR64, || {
        "localisateur ZIP64 absent".into()
    })?;
    let disque_fin64 = c.u32()?;
    let offset_fin64 = c.u64()?;
    let nb_disques = c.u32()?;
    exiger(disque_fin64 == 0 && nb_disques == 1, || {
        "localisateur ZIP64 : un seul disque attendu".into()
    })?;
    // Fin ZIP64 (56 octets) juste avant le localisateur.
    let debut_fin64 = debut_loc
        .checked_sub(56)
        .ok_or_else(|| ecart("fin ZIP64 absente"))?;
    exiger(vers_usize(offset_fin64)? == debut_fin64, || {
        "position de la fin ZIP64 incohérente".into()
    })?;
    let mut c = Curseur::a(octets, debut_fin64);
    exiger(c.u32()? == SIG_FIN64, || "fin ZIP64 absente".into())?;
    let taille_enr = c.u64()?;
    let (faite_par, requise) = (c.u16()?, c.u16()?);
    let (d1, d2) = (c.u32()?, c.u32()?);
    let (nb1, nb2) = (c.u64()?, c.u64()?);
    let taille_cd = vers_usize(c.u64()?)?;
    let offset_cd = vers_usize(c.u64()?)?;
    exiger(
        taille_enr == 44
            && faite_par == VERSION_FAITE_PAR
            && requise == VERSION_REQUISE
            && d1 == 0
            && d2 == 0
            && nb1 == nb2,
        || "fin ZIP64 : champs non conformes au profil".into(),
    )?;
    let nb = vers_usize(nb1)?;
    exiger(nb <= MAX_ENTREES, || {
        format!("{nb} entrées : limite dépassée")
    })?;
    exiger(
        offset_cd.checked_add(taille_cd) == Some(debut_fin64),
        || "le répertoire central ne précède pas immédiatement la fin ZIP64".into(),
    )?;

    let mut entrees = Vec::with_capacity(nb.min(4096));
    let mut vus = BTreeSet::new();
    let mut c = Curseur::a(octets, offset_cd);
    let mut attendu_local = 0usize;
    let mut precedent: Option<String> = None;
    for i in 0..nb {
        exiger(c.u32()? == SIG_CENTRAL, || {
            format!("entrée centrale n° {i} illisible")
        })?;
        let faite_par = c.u16()?;
        let requise = c.u16()?;
        let drapeaux = c.u16()?;
        let methode = c.u16()?;
        let heure = c.u16()?;
        let date = c.u16()?;
        let crc = c.u32()?;
        let (comp32, nc32) = (c.u32()?, c.u32()?);
        let (l_nom, l_extra, l_comm) = (c.u16()?, c.u16()?, c.u16()?);
        let disque_debut = c.u16()?;
        let attr_int = c.u16()?;
        let attr_ext = c.u32()?;
        let offset32 = c.u32()?;
        let nom = c.prendre(usize::from(l_nom))?;
        let chemin = String::from_utf8(nom.to_vec())
            .map_err(|_| ecart(format!("entrée n° {i} : nom non UTF-8")))?;
        exiger(chemin_admis(&chemin), || {
            format!("chemin refusé : {chemin:?}")
        })?;
        let extra = c.prendre(usize::from(l_extra))?;
        let mut x = Curseur::a(extra, 0);
        exiger(
            l_extra == 28 && x.u16()? == EXTRA_ZIP64 && x.u16()? == 24,
            || {
                format!(
                    "{chemin} : seul le champ ZIP64 (24 octets) est admis au répertoire central"
                )
            },
        )?;
        let (taille, comp, offset) = (x.u64()?, x.u64()?, vers_usize(x.u64()?)?);
        exiger(
            faite_par == VERSION_FAITE_PAR
                && requise == VERSION_REQUISE
                && drapeaux == DRAPEAUX
                && methode == 0
                && heure == HEURE_DOS
                && date == DATE_DOS
                && comp32 == 0xFFFF_FFFF
                && nc32 == 0xFFFF_FFFF
                && l_comm == 0
                && disque_debut == 0
                && attr_int == 0
                && attr_ext == attributs(&chemin)
                && offset32 == 0xFFFF_FFFF
                && taille == comp,
            || {
                format!(
                    "{chemin} : métadonnées du répertoire central non conformes (méthode, date, attributs, drapeaux…)"
                )
            },
        )?;
        exiger(vus.insert(chemin.clone()), || {
            format!("{chemin} : entrée en double")
        })?;
        if let Some(p) = &precedent {
            exiger(cle_tri(p) < cle_tri(&chemin), || {
                format!("{chemin} : entrées non triées (ordre des octets, manifeste.* en dernier)")
            })?;
        }
        precedent = Some(chemin.clone());
        // En-tête local : contigu au précédent, identique au répertoire central.
        exiger(offset == attendu_local, || {
            format!("{chemin} : octets non couverts ou recouvrement avant l'en-tête local")
        })?;
        let mut l = Curseur::a(octets, offset);
        exiger(l.u32()? == SIG_LOCAL, || {
            format!("{chemin} : en-tête local absent")
        })?;
        let l_requise = l.u16()?;
        let l_drapeaux = l.u16()?;
        let l_methode = l.u16()?;
        let l_heure = l.u16()?;
        let l_date = l.u16()?;
        let l_crc = l.u32()?;
        let (l_comp32, l_nc32) = (l.u32()?, l.u32()?);
        let (l_lnom, l_lextra) = (l.u16()?, l.u16()?);
        let l_nom_octets = l.prendre(usize::from(l_lnom))?;
        let l_extra_octets = l.prendre(usize::from(l_lextra))?;
        let mut lx = Curseur::a(l_extra_octets, 0);
        exiger(
            l_lextra == 20 && lx.u16()? == EXTRA_ZIP64 && lx.u16()? == 16,
            || format!("{chemin} : seul le champ ZIP64 (16 octets) est admis dans l'en-tête local"),
        )?;
        let (l_taille, l_comp) = (lx.u64()?, lx.u64()?);
        exiger(
            l_requise == VERSION_REQUISE
                && l_drapeaux == DRAPEAUX
                && l_methode == 0
                && l_heure == HEURE_DOS
                && l_date == DATE_DOS
                && l_crc == crc
                && l_comp32 == 0xFFFF_FFFF
                && l_nc32 == 0xFFFF_FFFF
                && l_nom_octets == nom
                && l_taille == taille
                && l_comp == comp,
            || format!("{chemin} : en-tête local différent du répertoire central"),
        )?;
        let contenu = l.prendre(vers_usize(taille)?)?;
        exiger(crc32(contenu) == crc, || {
            format!("{chemin} : CRC-32 incorrect (conteneur corrompu)")
        })?;
        attendu_local = l.pos;
        entrees.push(EntreeZip {
            chemin,
            contenu: contenu.to_vec(),
        });
    }
    exiger(attendu_local == offset_cd, || {
        "octets non couverts entre les données et le répertoire central".into()
    })?;
    exiger(c.pos == debut_fin64, || {
        "répertoire central : taille déclarée incohérente".into()
    })?;
    Ok(entrees)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn crc32_vecteur_connu() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn chemins_et_tri() {
        assert!(chemin_admis("donnees/enregistrements.jsonl"));
        for c in ["/abs", "a/../b", "a//b", "a/", "./a", "a\\b", "é", ""] {
            assert!(!chemin_admis(c), "{c}");
        }
        assert!(cle_tri("zzz") < cle_tri("manifeste.json"));
        assert!(cle_tri("manifeste.json") < cle_tri("manifeste.sig.json"));
        assert!(cle_tri("manifeste.sig.json") < cle_tri("manifeste.tsr"));
        assert_eq!(attributs("outils/tilo-verify-x86_64"), ATTR_EXECUTABLE);
        assert_eq!(attributs("outils/SOURCES.txt"), ATTR_FICHIER);
    }

    #[test]
    fn fichier_tronque_refuse() {
        assert!(lire_zip(b"PK").is_err());
        assert!(lire_zip(&[0u8; 200]).is_err());
    }
}
