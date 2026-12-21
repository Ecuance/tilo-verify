// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Séparation de domaine et encodage du cadre binaire (MS § 4.2).
//!
//! Toute entrée de hash ou de signature commence par une **étiquette de domaine** ASCII terminée
//! par `0x00`, puis des champs TLV à longueurs explicites, gros-boutistes : aucune ambiguïté de
//! concaténation. Le mode formation utilise un préfixe distinct (`FR-TILO-ECOLE/…`, MS § 9) :
//! un enregistrement de formation ne peut jamais être pris pour un enregistrement réel.
//!
//! Préfixe `FR-TILO` : la conception (MS § 4.2) écrit encore `FR-TILO`, nom de travail du
//! projet avant « Tilo ». Ce sont des constantes de protocole ; tant que `canon_v = 1` n'est pas
//! figé (`CANON_V_FIGE = false`), le renommage ne casse aucune donnée probante. Le suffixe
//! historique `ECOLE` du mode formation est conservé (CL § 16, I-01).

/// Mode d'exploitation d'une source (CLAUDE.md règle 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// Exploitation réelle.
    Reel,
    /// Mode école / formation, strictement isolé (sources `F-*`).
    Formation,
}

impl Mode {
    /// Code canonique (`REEL` ou `FORMATION`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Mode::Reel => "REEL",
            Mode::Formation => "FORMATION",
        }
    }

    /// Lit un code canonique.
    #[must_use]
    pub fn depuis_code(code: &str) -> Option<Self> {
        match code {
            "REEL" => Some(Mode::Reel),
            "FORMATION" => Some(Mode::Formation),
            _ => None,
        }
    }
}

/// Domaine d'utilisation d'un condensat ou d'une signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Domaine {
    /// Hash d'un enregistrement (`FR-TILO/ENR/1\0`).
    Enregistrement,
    /// Hash de genèse d'une source (`FR-TILO/GENESE/1\0`).
    Genese,
    /// Message signé, TBS (`FR-TILO/SIG/1\0`).
    Signature,
    /// Feuille d'arbre de Merkle (`FR-TILO/MERKLE-FEUILLE/1\0`, MS § 4.4).
    MerkleFeuille,
    /// Nœud d'arbre de Merkle (`FR-TILO/MERKLE-NOEUD/1\0`).
    MerkleNoeud,
    /// Racine d'un arbre vide (`FR-TILO/MERKLE-VIDE/1\0`).
    MerkleVide,
    /// Signature du manifeste d'archive (`FR-TILO/MANIFESTE/1\0`, AR § 9.2).
    Manifeste,
    /// Signature du fichier ZIP complet d'une archive (`FR-TILO/ARCHIVE/1\0`, AR § 9.2, § 22).
    Archive,
}

impl Domaine {
    /// Étiquette de domaine, `0x00` final compris.
    #[must_use]
    pub const fn etiquette(self, mode: Mode) -> &'static [u8] {
        match (self, mode) {
            (Domaine::Enregistrement, Mode::Reel) => b"FR-TILO/ENR/1\0",
            (Domaine::Enregistrement, Mode::Formation) => b"FR-TILO-ECOLE/ENR/1\0",
            (Domaine::Genese, Mode::Reel) => b"FR-TILO/GENESE/1\0",
            (Domaine::Genese, Mode::Formation) => b"FR-TILO-ECOLE/GENESE/1\0",
            (Domaine::Signature, Mode::Reel) => b"FR-TILO/SIG/1\0",
            (Domaine::Signature, Mode::Formation) => b"FR-TILO-ECOLE/SIG/1\0",
            (Domaine::MerkleFeuille, Mode::Reel) => b"FR-TILO/MERKLE-FEUILLE/1\0",
            (Domaine::MerkleFeuille, Mode::Formation) => b"FR-TILO-ECOLE/MERKLE-FEUILLE/1\0",
            (Domaine::MerkleNoeud, Mode::Reel) => b"FR-TILO/MERKLE-NOEUD/1\0",
            (Domaine::MerkleNoeud, Mode::Formation) => b"FR-TILO-ECOLE/MERKLE-NOEUD/1\0",
            (Domaine::MerkleVide, Mode::Reel) => b"FR-TILO/MERKLE-VIDE/1\0",
            (Domaine::MerkleVide, Mode::Formation) => b"FR-TILO-ECOLE/MERKLE-VIDE/1\0",
            (Domaine::Manifeste, Mode::Reel) => b"FR-TILO/MANIFESTE/1\0",
            (Domaine::Manifeste, Mode::Formation) => b"FR-TILO-ECOLE/MANIFESTE/1\0",
            (Domaine::Archive, Mode::Reel) => b"FR-TILO/ARCHIVE/1\0",
            (Domaine::Archive, Mode::Formation) => b"FR-TILO-ECOLE/ARCHIVE/1\0",
        }
    }
}

/// Erreur d'encodage du cadre.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurCadre {
    /// Un champ dépasse la capacité de son préfixe de longueur.
    #[error("champ de {taille} octets trop long pour un préfixe de longueur sur {bits} bits")]
    ChampTropLong {
        /// Taille du champ.
        taille: usize,
        /// Largeur du préfixe (16 ou 32).
        bits: u8,
    },
}

/// Constructeur de cadre : `etiquette ‖ be16 ‖ be64 ‖ lv16 ‖ lv32 …` (MS § 4.2, notation).
#[derive(Debug)]
pub(crate) struct Cadre(Vec<u8>);

impl Cadre {
    /// Commence un cadre par son étiquette de domaine.
    pub(crate) fn nouveau(domaine: Domaine, mode: Mode) -> Self {
        Cadre(domaine.etiquette(mode).to_vec())
    }

    /// Entier 16 bits gros-boutiste.
    pub(crate) fn be16(&mut self, valeur: u16) -> &mut Self {
        self.0.extend_from_slice(&valeur.to_be_bytes());
        self
    }

    /// Entier 64 bits gros-boutiste.
    pub(crate) fn be64(&mut self, valeur: u64) -> &mut Self {
        self.0.extend_from_slice(&valeur.to_be_bytes());
        self
    }

    /// `lv16(b) = be16(len(b)) ‖ b`.
    pub(crate) fn lv16(&mut self, octets: &[u8]) -> Result<&mut Self, ErreurCadre> {
        let longueur = u16::try_from(octets.len()).map_err(|_| ErreurCadre::ChampTropLong {
            taille: octets.len(),
            bits: 16,
        })?;
        self.0.extend_from_slice(&longueur.to_be_bytes());
        self.0.extend_from_slice(octets);
        Ok(self)
    }

    /// `lv32(b) = be32(len(b)) ‖ b`.
    pub(crate) fn lv32(&mut self, octets: &[u8]) -> Result<&mut Self, ErreurCadre> {
        let longueur = u32::try_from(octets.len()).map_err(|_| ErreurCadre::ChampTropLong {
            taille: octets.len(),
            bits: 32,
        })?;
        self.0.extend_from_slice(&longueur.to_be_bytes());
        self.0.extend_from_slice(octets);
        Ok(self)
    }

    /// Octets du cadre.
    pub(crate) fn fin(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cadre_tlv() -> Result<(), ErreurCadre> {
        let mut c = Cadre::nouveau(Domaine::Signature, Mode::Reel);
        c.be16(0x0101).be64(7).lv16(b"ab")?.lv32(b"c")?;
        let octets = c.fin();
        let mut attendu = b"FR-TILO/SIG/1\0".to_vec();
        attendu.extend_from_slice(&[
            0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 7, 0, 2, b'a', b'b', 0, 0, 0, 1, b'c',
        ]);
        assert_eq!(octets, attendu);
        Ok(())
    }

    #[test]
    fn champ_trop_long() {
        let mut c = Cadre::nouveau(Domaine::Genese, Mode::Formation);
        let gros = vec![0u8; 70_000];
        assert_eq!(
            c.lv16(&gros).map(|_| ()),
            Err(ErreurCadre::ChampTropLong {
                taille: 70_000,
                bits: 16
            })
        );
    }

    #[test]
    fn etiquettes_distinctes_en_formation() {
        for d in [
            Domaine::Enregistrement,
            Domaine::Genese,
            Domaine::Signature,
            Domaine::MerkleFeuille,
            Domaine::MerkleNoeud,
            Domaine::MerkleVide,
        ] {
            assert_ne!(d.etiquette(Mode::Reel), d.etiquette(Mode::Formation));
            assert_eq!(d.etiquette(Mode::Reel).last(), Some(&0u8));
        }
    }
}
