// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Sérialisation canonique `canon_v = 1` — **PROVISOIRE, NON FIGÉE**.
//!
//! Format (MS § 4.1) : JSON canonique RFC 8785 (JCS), restreint :
//! 1. objets à clés ASCII `snake_case` (`[a-z][a-z0-9_]*`, 64 caractères au plus), triées ; pour des
//!    clés ASCII, l'ordre JCS (unités UTF-16) coïncide avec l'ordre des octets ;
//! 2. **aucun flottant**, entiers seulement, bornés à |n| ≤ 2^53 − 1 (jamais d'arrondi) ;
//! 3. chaînes en Unicode **NFC**, sans caractère de contrôle (catégorie Cc : C0, DEL, C1) ;
//!    seuls le guillemet et la barre oblique inverse sont donc échappés ;
//! 4. pas de `null` (un champ optionnel absent est omis), pas d'espace ;
//! 5. booléens, tableaux et objets ; profondeur d'imbrication bornée.
//!
//! Le décodeur est strict : il refuse toute forme qui ne serait pas produite à l'identique par
//! l'encodeur (zéros non significatifs, `-0`, clés non triées ou dupliquées, échappements non
//! canoniques, espaces), puis ré-encode et compare, par sécurité. Ainsi
//! `encoder(decoder(x)) == x` pour tout `x` accepté (vérification MS § 4.3 point 2).
//!
//! **Statut** : la liste et l'ordre des champs peuvent être imposés par le référentiel de
//! certification (D-CERT-01/02, MS R1). Lot 1 tranché le 2026-12-18, mais `canon_v = 1` n'est
//! pas figé avant réception du référentiel du certificateur (D-CERT-03) ([`CANON_V_FIGE`] = `false`) : les vecteurs `insta` peuvent encore changer.

use std::collections::BTreeMap;

use unicode_normalization::{UnicodeNormalization, is_nfc};

/// Version du canonicaliseur implémentée.
pub const CANON_V: u16 = 1;

/// `false` tant que `canon_v = 1` n'est pas figé (décisions du lot 1 non tranchées).
pub const CANON_V_FIGE: bool = false;

/// Plus grand entier canonique (2^53 − 1).
pub const ENTIER_MAX: i64 = 9_007_199_254_740_991;

/// Longueur maximale d'une chaîne, en caractères (hypothèse ; les champs métier ont leurs propres
/// bornes, ex. libellé : 200 caractères).
pub const LONGUEUR_MAX_CHAINE: usize = 4096;

/// Longueur maximale d'un nom de champ.
pub const LONGUEUR_MAX_CLE: usize = 64;

/// Profondeur maximale d'imbrication (hypothèse).
pub const PROFONDEUR_MAX: usize = 16;

/// Valeur canonique.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValeurCanonique {
    /// Booléen.
    Booleen(bool),
    /// Entier borné à ±(2^53 − 1).
    Entier(i64),
    /// Chaîne NFC sans caractère de contrôle.
    Chaine(String),
    /// Tableau.
    Tableau(Vec<ValeurCanonique>),
    /// Objet (clés triées par construction).
    Objet(BTreeMap<String, ValeurCanonique>),
}

impl ValeurCanonique {
    /// Chaîne (normalisée en NFC à la construction).
    #[must_use]
    pub fn chaine(texte: &str) -> Self {
        ValeurCanonique::Chaine(normaliser_texte(texte))
    }

    /// Objet construit depuis des paires (clé, valeur) ; en cas de doublon, la dernière l'emporte.
    #[must_use]
    pub fn objet<'a>(paires: impl IntoIterator<Item = (&'a str, ValeurCanonique)>) -> Self {
        ValeurCanonique::Objet(paires.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    /// Contenu d'un objet.
    #[must_use]
    pub fn en_objet(&self) -> Option<&BTreeMap<String, ValeurCanonique>> {
        match self {
            ValeurCanonique::Objet(m) => Some(m),
            _ => None,
        }
    }

    /// Contenu d'une chaîne.
    #[must_use]
    pub fn en_chaine(&self) -> Option<&str> {
        match self {
            ValeurCanonique::Chaine(s) => Some(s),
            _ => None,
        }
    }

    /// Valeur d'un entier.
    #[must_use]
    pub fn en_entier(&self) -> Option<i64> {
        match self {
            ValeurCanonique::Entier(n) => Some(*n),
            _ => None,
        }
    }
}

/// Erreurs de canonicalisation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurCanon {
    /// Entier hors de ±(2^53 − 1).
    #[error("entier hors de la borne canonique ±(2^53 − 1)")]
    EntierHorsBorne,
    /// Chaîne non normalisée NFC.
    #[error("chaîne non normalisée en Unicode NFC")]
    ChaineNonNfc,
    /// Caractère de contrôle.
    #[error("caractère de contrôle U+{code:04X} interdit")]
    CaractereControle {
        /// Point de code.
        code: u32,
    },
    /// Chaîne trop longue.
    #[error("chaîne de {longueur} caractères (maximum {max})")]
    ChaineTropLongue {
        /// Longueur en caractères.
        longueur: usize,
        /// Maximum admis.
        max: usize,
    },
    /// Nom de champ invalide.
    #[error("nom de champ invalide : {cle:?} (ASCII snake_case attendu)")]
    CleInvalide {
        /// Clé fautive.
        cle: String,
    },
    /// Imbrication trop profonde.
    #[error("profondeur d'imbrication supérieure à {max}")]
    ProfondeurExcessive {
        /// Maximum admis.
        max: usize,
    },
    /// Syntaxe JSON invalide.
    #[error("syntaxe invalide à l'octet {position} : {raison}")]
    Syntaxe {
        /// Position en octets.
        position: usize,
        /// Explication.
        raison: &'static str,
    },
    /// JSON valide mais non canonique.
    #[error("forme non canonique à l'octet {position} : {raison}")]
    NonCanonique {
        /// Position en octets.
        position: usize,
        /// Explication.
        raison: &'static str,
    },
    /// UTF-8 invalide.
    #[error("UTF-8 invalide dans la chaîne commençant à l'octet {position}")]
    Utf8Invalide {
        /// Position en octets.
        position: usize,
    },
    /// Nombre non entier.
    #[error("flottant interdit à l'octet {position}")]
    FlottantInterdit {
        /// Position en octets.
        position: usize,
    },
    /// `null` rencontré.
    #[error("null interdit à l'octet {position} (un champ optionnel absent est omis)")]
    NullInterdit {
        /// Position en octets.
        position: usize,
    },
}

/// Normalise un texte en Unicode NFC (à appliquer **avant** canonicalisation, MS § 4.1 règle 4).
#[must_use]
pub fn normaliser_texte(texte: &str) -> String {
    texte.nfc().collect()
}

/// Vérifie qu'un texte est canonique : NFC, sans caractère de contrôle, longueur bornée.
pub fn verifier_texte(texte: &str) -> Result<(), ErreurCanon> {
    let longueur = texte.chars().count();
    if longueur > LONGUEUR_MAX_CHAINE {
        return Err(ErreurCanon::ChaineTropLongue {
            longueur,
            max: LONGUEUR_MAX_CHAINE,
        });
    }
    if let Some(c) = texte.chars().find(|c| c.is_control()) {
        return Err(ErreurCanon::CaractereControle { code: u32::from(c) });
    }
    if !is_nfc(texte) {
        return Err(ErreurCanon::ChaineNonNfc);
    }
    Ok(())
}

fn verifier_cle(cle: &str) -> Result<(), ErreurCanon> {
    let mut octets = cle.bytes();
    let valide = (1..=LONGUEUR_MAX_CLE).contains(&cle.len())
        && octets.next().is_some_and(|b| b.is_ascii_lowercase())
        && octets.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if valide {
        Ok(())
    } else {
        Err(ErreurCanon::CleInvalide {
            cle: cle.to_owned(),
        })
    }
}

fn verifier_entier(n: i64) -> Result<(), ErreurCanon> {
    if (-ENTIER_MAX..=ENTIER_MAX).contains(&n) {
        Ok(())
    } else {
        Err(ErreurCanon::EntierHorsBorne)
    }
}

/// Encode une valeur sous sa forme canonique (octets UTF-8).
pub fn encoder(valeur: &ValeurCanonique) -> Result<Vec<u8>, ErreurCanon> {
    let mut sortie = Vec::new();
    ecrire(valeur, &mut sortie, 0)?;
    Ok(sortie)
}

const GUILLEMET: u8 = b'"';
const BARRE_INVERSE: u8 = 0x5c;

fn ecrire_chaine(texte: &str, sortie: &mut Vec<u8>) {
    sortie.push(GUILLEMET);
    for c in texte.chars() {
        match c {
            '"' => sortie.extend_from_slice(&[BARRE_INVERSE, GUILLEMET]),
            '\x5c' => sortie.extend_from_slice(&[BARRE_INVERSE, BARRE_INVERSE]),
            _ => {
                let mut tampon = [0u8; 4];
                sortie.extend_from_slice(c.encode_utf8(&mut tampon).as_bytes());
            }
        }
    }
    sortie.push(GUILLEMET);
}

fn ecrire(
    valeur: &ValeurCanonique,
    sortie: &mut Vec<u8>,
    profondeur: usize,
) -> Result<(), ErreurCanon> {
    if profondeur > PROFONDEUR_MAX {
        return Err(ErreurCanon::ProfondeurExcessive {
            max: PROFONDEUR_MAX,
        });
    }
    match valeur {
        ValeurCanonique::Booleen(true) => sortie.extend_from_slice(b"true"),
        ValeurCanonique::Booleen(false) => sortie.extend_from_slice(b"false"),
        ValeurCanonique::Entier(n) => {
            verifier_entier(*n)?;
            sortie.extend_from_slice(n.to_string().as_bytes());
        }
        ValeurCanonique::Chaine(s) => {
            verifier_texte(s)?;
            ecrire_chaine(s, sortie);
        }
        ValeurCanonique::Tableau(elements) => {
            sortie.push(b'[');
            for (i, element) in elements.iter().enumerate() {
                if i > 0 {
                    sortie.push(b',');
                }
                ecrire(element, sortie, profondeur.saturating_add(1))?;
            }
            sortie.push(b']');
        }
        ValeurCanonique::Objet(champs) => {
            sortie.push(b'{');
            for (i, (cle, element)) in champs.iter().enumerate() {
                if i > 0 {
                    sortie.push(b',');
                }
                verifier_cle(cle)?;
                ecrire_chaine(cle, sortie);
                sortie.push(b':');
                ecrire(element, sortie, profondeur.saturating_add(1))?;
            }
            sortie.push(b'}');
        }
    }
    Ok(())
}

/// Décode des octets canoniques ; refuse toute forme non canonique.
pub fn decoder(octets: &[u8]) -> Result<ValeurCanonique, ErreurCanon> {
    let mut lecteur = Lecteur {
        octets,
        position: 0,
    };
    let valeur = lecteur.valeur(0)?;
    if lecteur.position != octets.len() {
        return Err(ErreurCanon::Syntaxe {
            position: lecteur.position,
            raison: "octets après la valeur racine",
        });
    }
    // Défense en profondeur : le ré-encodage doit redonner exactement les mêmes octets.
    if encoder(&valeur)? != octets {
        return Err(ErreurCanon::NonCanonique {
            position: 0,
            raison: "le ré-encodage diffère de l'entrée",
        });
    }
    Ok(valeur)
}

struct Lecteur<'a> {
    octets: &'a [u8],
    position: usize,
}

impl Lecteur<'_> {
    fn courant(&self) -> Option<u8> {
        self.octets.get(self.position).copied()
    }

    fn avancer(&mut self) {
        self.position = self.position.saturating_add(1);
    }

    fn syntaxe(&self, raison: &'static str) -> ErreurCanon {
        ErreurCanon::Syntaxe {
            position: self.position,
            raison,
        }
    }

    fn attendre(&mut self, octet: u8, raison: &'static str) -> Result<(), ErreurCanon> {
        if self.courant() == Some(octet) {
            self.avancer();
            Ok(())
        } else {
            Err(self.syntaxe(raison))
        }
    }

    fn mot(&mut self, mot: &'static [u8]) -> Result<(), ErreurCanon> {
        let fin = self.position.saturating_add(mot.len());
        if self.octets.get(self.position..fin) == Some(mot) {
            self.position = fin;
            Ok(())
        } else {
            Err(self.syntaxe("littéral inconnu"))
        }
    }

    fn valeur(&mut self, profondeur: usize) -> Result<ValeurCanonique, ErreurCanon> {
        if profondeur > PROFONDEUR_MAX {
            return Err(ErreurCanon::ProfondeurExcessive {
                max: PROFONDEUR_MAX,
            });
        }
        match self.courant() {
            Some(b't') => self.mot(b"true").map(|()| ValeurCanonique::Booleen(true)),
            Some(b'f') => self.mot(b"false").map(|()| ValeurCanonique::Booleen(false)),
            Some(b'n') => Err(ErreurCanon::NullInterdit {
                position: self.position,
            }),
            Some(GUILLEMET) => self.chaine().map(ValeurCanonique::Chaine),
            Some(b'-' | b'0'..=b'9') => self.entier().map(ValeurCanonique::Entier),
            Some(b'[') => self.tableau(profondeur),
            Some(b'{') => self.objet(profondeur),
            Some(b' ' | 0x09 | 0x0a | 0x0d) => Err(ErreurCanon::NonCanonique {
                position: self.position,
                raison: "espace interdit",
            }),
            Some(_) => Err(self.syntaxe("valeur attendue")),
            None => Err(self.syntaxe("fin inattendue")),
        }
    }

    fn entier(&mut self) -> Result<i64, ErreurCanon> {
        let negatif = self.courant() == Some(b'-');
        if negatif {
            self.avancer();
        }
        let mut valeur: i64 = 0;
        match self.courant() {
            Some(b'0') => {
                self.avancer();
                if matches!(self.courant(), Some(b'0'..=b'9')) {
                    return Err(ErreurCanon::NonCanonique {
                        position: self.position,
                        raison: "zéro non significatif",
                    });
                }
                if negatif {
                    return Err(ErreurCanon::NonCanonique {
                        position: self.position,
                        raison: "-0",
                    });
                }
            }
            Some(b'1'..=b'9') => {
                while let Some(c @ b'0'..=b'9') = self.courant() {
                    valeur = valeur
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(i64::from(c - b'0')))
                        .filter(|v| *v <= ENTIER_MAX)
                        .ok_or(ErreurCanon::EntierHorsBorne)?;
                    self.avancer();
                }
            }
            _ => return Err(self.syntaxe("chiffre attendu")),
        }
        if matches!(self.courant(), Some(b'.' | b'e' | b'E')) {
            return Err(ErreurCanon::FlottantInterdit {
                position: self.position,
            });
        }
        if negatif {
            valeur.checked_neg().ok_or(ErreurCanon::EntierHorsBorne)
        } else {
            Ok(valeur)
        }
    }

    fn chaine(&mut self) -> Result<String, ErreurCanon> {
        self.attendre(GUILLEMET, "guillemet attendu")?;
        let debut = self.position;
        let mut octets = Vec::new();
        loop {
            match self.courant() {
                None => return Err(self.syntaxe("chaîne non terminée")),
                Some(GUILLEMET) => {
                    self.avancer();
                    break;
                }
                Some(BARRE_INVERSE) => {
                    self.avancer();
                    match self.courant() {
                        Some(c @ (GUILLEMET | BARRE_INVERSE)) => octets.push(c),
                        Some(_) => {
                            return Err(ErreurCanon::NonCanonique {
                                position: self.position,
                                raison: "échappement non canonique ou caractère interdit",
                            });
                        }
                        None => return Err(self.syntaxe("chaîne non terminée")),
                    }
                    self.avancer();
                }
                Some(c @ 0x00..=0x1f) => {
                    return Err(ErreurCanon::CaractereControle { code: u32::from(c) });
                }
                Some(c) => {
                    octets.push(c);
                    self.avancer();
                }
            }
        }
        let texte =
            String::from_utf8(octets).map_err(|_| ErreurCanon::Utf8Invalide { position: debut })?;
        verifier_texte(&texte)?;
        Ok(texte)
    }

    fn tableau(&mut self, profondeur: usize) -> Result<ValeurCanonique, ErreurCanon> {
        self.attendre(b'[', "crochet ouvrant attendu")?;
        let mut elements = Vec::new();
        if self.courant() == Some(b']') {
            self.avancer();
            return Ok(ValeurCanonique::Tableau(elements));
        }
        loop {
            elements.push(self.valeur(profondeur.saturating_add(1))?);
            match self.courant() {
                Some(b',') => self.avancer(),
                Some(b']') => {
                    self.avancer();
                    return Ok(ValeurCanonique::Tableau(elements));
                }
                _ => return Err(self.syntaxe("virgule ou crochet fermant attendu")),
            }
        }
    }

    fn objet(&mut self, profondeur: usize) -> Result<ValeurCanonique, ErreurCanon> {
        self.attendre(b'{', "accolade ouvrante attendue")?;
        let mut champs = BTreeMap::new();
        if self.courant() == Some(b'}') {
            self.avancer();
            return Ok(ValeurCanonique::Objet(champs));
        }
        let mut precedente: Option<String> = None;
        loop {
            let position_cle = self.position;
            let cle = self.chaine()?;
            verifier_cle(&cle)?;
            if precedente
                .as_ref()
                .is_some_and(|p| p.as_str() >= cle.as_str())
            {
                return Err(ErreurCanon::NonCanonique {
                    position: position_cle,
                    raison: "clés non triées ou dupliquées",
                });
            }
            self.attendre(b':', "deux-points attendu")?;
            let valeur = self.valeur(profondeur.saturating_add(1))?;
            precedente = Some(cle.clone());
            champs.insert(cle, valeur);
            match self.courant() {
                Some(b',') => self.avancer(),
                Some(b'}') => {
                    self.avancer();
                    return Ok(ValeurCanonique::Objet(champs));
                }
                _ => return Err(self.syntaxe("virgule ou accolade fermante attendue")),
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn exemple() -> ValeurCanonique {
        ValeurCanonique::objet([
            ("t", ValeurCanonique::chaine("TICKET")),
            ("v", ValeurCanonique::Entier(1)),
            (
                "libelle",
                ValeurCanonique::chaine("Café crème \"double\" \x5c 1/2"),
            ),
            ("montant_ttc", ValeurCanonique::Entier(-1250)),
            ("perpetuel", ValeurCanonique::Entier(ENTIER_MAX)),
            ("offert", ValeurCanonique::Booleen(false)),
            (
                "lignes",
                ValeurCanonique::Tableau(vec![
                    ValeurCanonique::objet([("qte_milli", ValeurCanonique::Entier(1500))]),
                    ValeurCanonique::Tableau(vec![]),
                ]),
            ),
        ])
    }

    #[test]
    fn vecteur_fige_texte_et_hex() {
        let octets = encoder(&exemple()).unwrap();
        let texte = String::from_utf8(octets.clone()).unwrap();
        insta::assert_snapshot!("canon_v1_exemple_texte", texte);
        insta::assert_snapshot!("canon_v1_exemple_hex", hex::encode(&octets));
        assert_eq!(decoder(&octets).unwrap(), exemple());
    }

    #[test]
    fn nfc_applique_a_la_construction() {
        // « é » décomposé (e + U+0301) devient « é » précomposé.
        let v = ValeurCanonique::chaine("e\u{301}");
        assert_eq!(v, ValeurCanonique::Chaine("\u{e9}".to_owned()));
        let brut = ValeurCanonique::Chaine("e\u{301}".to_owned());
        assert_eq!(encoder(&brut), Err(ErreurCanon::ChaineNonNfc));
    }

    #[test]
    fn refus_des_formes_non_canoniques() {
        let cas: [&[u8]; 18] = [
            b"{\"b\":1,\"a\":2}",
            b"{\"a\":1,\"a\":1}",
            b"{\"a\": 1}",
            b"[01]",
            b"[-0]",
            b"[1.0]",
            b"[1e3]",
            b"[null]",
            b"[\"\x5cu0041\"]",
            b"[\"\x5cn\"]",
            b"[\"\x5c/\"]",
            b"{\"A\":1}",
            b"{\"_a\":1}",
            b"[9007199254740992]",
            b"[-9007199254740992]",
            b"[1] ",
            b"[\"\xff\"]",
            b"[\"\x01\"]",
        ];
        for octets in cas {
            assert!(
                decoder(octets).is_err(),
                "{:?}",
                String::from_utf8_lossy(octets)
            );
        }
        assert_eq!(
            encoder(&ValeurCanonique::Entier(ENTIER_MAX + 1)),
            Err(ErreurCanon::EntierHorsBorne)
        );
        assert!(encoder(&ValeurCanonique::chaine("a\tb")).is_err());
        assert!(encoder(&ValeurCanonique::chaine("a\u{85}b")).is_err());
    }

    #[test]
    fn profondeur_bornee() {
        let mut v = ValeurCanonique::Entier(0);
        for _ in 0..=PROFONDEUR_MAX {
            v = ValeurCanonique::Tableau(vec![v]);
        }
        assert!(matches!(
            encoder(&v),
            Err(ErreurCanon::ProfondeurExcessive { .. })
        ));
        let profond = format!("{}0{}", "[".repeat(100), "]".repeat(100));
        assert!(matches!(
            decoder(profond.as_bytes()),
            Err(ErreurCanon::ProfondeurExcessive { .. })
        ));
    }

    fn strategie_cle() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9_]{0,10}"
    }

    fn strategie_valeur() -> impl Strategy<Value = ValeurCanonique> {
        let feuille = prop_oneof![
            any::<bool>().prop_map(ValeurCanonique::Booleen),
            (-ENTIER_MAX..=ENTIER_MAX).prop_map(ValeurCanonique::Entier),
            "\\PC{0,20}".prop_map(|s| ValeurCanonique::chaine(&s)),
        ];
        feuille.prop_recursive(4, 48, 6, |interne| {
            prop_oneof![
                prop::collection::vec(interne.clone(), 0..6).prop_map(ValeurCanonique::Tableau),
                prop::collection::btree_map(strategie_cle(), interne, 0..6)
                    .prop_map(ValeurCanonique::Objet),
            ]
        })
    }

    proptest! {
        #[test]
        fn aller_retour(v in strategie_valeur()) {
            let octets = encoder(&v).unwrap();
            let relu = decoder(&octets).unwrap();
            prop_assert_eq!(&relu, &v);
            prop_assert_eq!(encoder(&relu).unwrap(), octets);
        }

        #[test]
        fn valeurs_egales_memes_octets(v in strategie_valeur()) {
            let copie = v.clone();
            prop_assert_eq!(encoder(&v).unwrap(), encoder(&copie).unwrap());
        }

        #[test]
        fn decodeur_ne_panique_jamais(octets in prop::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(v) = decoder(&octets) {
                prop_assert_eq!(encoder(&v).unwrap(), octets);
            }
        }
    }
}
