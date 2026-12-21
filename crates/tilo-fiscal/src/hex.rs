// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Encodage hexadécimal minuscule (MS § 4.1 règle 7), sans dépendance.

/// Convertit un quartet (0..=15) en chiffre hexadécimal minuscule.
fn chiffre(quartet: u8) -> char {
    match quartet {
        0..=9 => char::from(b'0'.wrapping_add(quartet)),
        _ => char::from(b'a'.wrapping_add(quartet.wrapping_sub(10) & 0x0f)),
    }
}

/// Encode des octets en hexadécimal minuscule.
pub(crate) fn encoder(octets: &[u8]) -> String {
    let mut sortie = String::with_capacity(octets.len().saturating_mul(2));
    for octet in octets {
        sortie.push(chiffre(octet >> 4));
        sortie.push(chiffre(octet & 0x0f));
    }
    sortie
}

/// Valeur d'un chiffre hexadécimal **minuscule** (les majuscules sont refusées : forme canonique).
fn valeur(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

/// Décode une chaîne hexadécimale minuscule ; `None` si elle est mal formée.
pub(crate) fn decoder(texte: &str) -> Option<Vec<u8>> {
    let octets = texte.as_bytes();
    let (paires, reste) = octets.as_chunks::<2>();
    if !reste.is_empty() {
        return None;
    }
    let mut sortie = Vec::with_capacity(paires.len());
    for [haut, bas] in paires {
        sortie.push((valeur(*haut)? << 4) | valeur(*bas)?);
    }
    Some(sortie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour() {
        let octets: Vec<u8> = (0u8..=255).collect();
        let texte = encoder(&octets);
        assert_eq!(decoder(&texte), Some(octets));
        assert_eq!(encoder(&[0xab, 0x01]), "ab01");
        assert_eq!(decoder("AB"), None);
        assert_eq!(decoder("abc"), None);
    }
}
