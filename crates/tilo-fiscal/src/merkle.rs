// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Arbres de Merkle SHA-512 à séparation de domaine (MS § 4.4), d'après RFC 6962 :
//!
//! ```text
//! feuille(h)   = SHA-512("FR-TILO/MERKLE-FEUILLE/1\0" ‖ h)
//! noeud(g, d)  = SHA-512("FR-TILO/MERKLE-NOEUD/1\0" ‖ g ‖ d)
//! MTH([])      = SHA-512("FR-TILO/MERKLE-VIDE/1\0")
//! MTH([h])     = feuille(h)
//! MTH(D[0..n]) = noeud(MTH(D[0..k]), MTH(D[k..n])), k = plus grande puissance de 2 < n
//! ```
//!
//! Préfixe `FR-TILO-ECOLE/…` en mode formation (MS § 9, INV-CLO-13). Utilisé par les clôtures
//! (couverture d'un Z, inclusions d'une M ou d'une A, INV-CLO-03).

use crate::domaine::{Domaine, Mode};
use crate::hachage::{Empreinte512, sha512};

fn hacher(domaine: Domaine, mode: Mode, parties: &[&[u8]]) -> Empreinte512 {
    let mut octets = domaine.etiquette(mode).to_vec();
    for p in parties {
        octets.extend_from_slice(p);
    }
    sha512(&octets)
}

/// Hash d'une feuille.
#[must_use]
pub fn feuille(mode: Mode, h: &Empreinte512) -> Empreinte512 {
    hacher(Domaine::MerkleFeuille, mode, &[h.octets()])
}

/// Hash d'un nœud interne.
#[must_use]
pub fn noeud(mode: Mode, gauche: &Empreinte512, droite: &Empreinte512) -> Empreinte512 {
    hacher(
        Domaine::MerkleNoeud,
        mode,
        &[gauche.octets(), droite.octets()],
    )
}

/// Racine (MTH) d'une liste de hashes, dans l'ordre donné.
#[must_use]
pub fn racine(mode: Mode, hashes: &[Empreinte512]) -> Empreinte512 {
    match hashes {
        [] => hacher(Domaine::MerkleVide, mode, &[]),
        [h] => feuille(mode, h),
        _ => {
            let n = hashes.len();
            let mut k = 1usize;
            while k.saturating_mul(2) < n {
                k = k.saturating_mul(2);
            }
            match hashes.split_at_checked(k) {
                Some((g, d)) => noeud(mode, &racine(mode, g), &racine(mode, d)),
                // Inaccessible : 1 ≤ k < n.
                None => hacher(Domaine::MerkleVide, mode, &[]),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn h(o: u8) -> Empreinte512 {
        Empreinte512::depuis_octets([o; 64])
    }

    #[test]
    fn structure_rfc6962() {
        let m = Mode::Reel;
        assert_eq!(racine(m, &[h(1)]), feuille(m, &h(1)));
        let deux = noeud(m, &feuille(m, &h(1)), &feuille(m, &h(2)));
        assert_eq!(racine(m, &[h(1), h(2)]), deux);
        // n = 3 : k = 2.
        let trois = noeud(m, &deux, &feuille(m, &h(3)));
        assert_eq!(racine(m, &[h(1), h(2), h(3)]), trois);
        // n = 5 : k = 4.
        let quatre = noeud(m, &deux, &noeud(m, &feuille(m, &h(3)), &feuille(m, &h(4))));
        assert_eq!(
            racine(m, &[h(1), h(2), h(3), h(4), h(5)]),
            noeud(m, &quatre, &feuille(m, &h(5)))
        );
    }

    #[test]
    fn modes_et_ordre_distincts() {
        let l = [h(1), h(2), h(3)];
        assert_ne!(racine(Mode::Reel, &l), racine(Mode::Formation, &l));
        assert_ne!(racine(Mode::Reel, &[]), racine(Mode::Formation, &[]));
        assert_ne!(
            racine(Mode::Reel, &l),
            racine(Mode::Reel, &[h(2), h(1), h(3)])
        );
        // Une feuille ne peut pas passer pour un nœud (séparation de domaine).
        assert_ne!(feuille(Mode::Reel, &h(1)), racine(Mode::Reel, &[]));
    }

    #[test]
    fn racine_figee() {
        insta::assert_snapshot!(
            "merkle_trois_feuilles",
            racine(Mode::Reel, &[h(1), h(2), h(3)]).en_hex()
        );
    }
}
