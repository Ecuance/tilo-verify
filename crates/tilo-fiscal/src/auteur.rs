// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Auteur d'une action d'administration inscrite dans la chaîne fiscale (publication du
//! catalogue, import ou validation de paramètres, export de contrôle) : identifiant du compte,
//! rôle, origine (`BACKOFFICE`, `MCP:<compte>`, `CLI`) et second facteur vérifié ou non.
//!
//! Forme canonique (objet fermé, MS § 4.1) :
//! `{"compte": texte, "origine": texte, "role": code, "second_facteur": booléen}`.
//!
//! L'auteur figure dans les `details` des événements JET `REFERENTIEL_PUBLIE`, `PARAM_MODIFIE`,
//! `PARAM_FISCAL_MODIFIE` et `EXPORT`, et dans le canon de l'enregistrement `EXPORT`.
//! Rétrocompatibilité : les événements `PARAM_*` antérieurs portent un auteur texte (identifiant
//! seul), et les `REFERENTIEL_PUBLIE` antérieurs n'en portent pas ; ces deux formes restent
//! vérifiables ([`crate::jet::EvenementJet::valider`]).
//!
//! Exigences : LEG-INALT-02 (traçabilité de l'auteur), TECH-JET-01, INA § 6.2, D-MCP-01.

use std::collections::BTreeMap;

use crate::canon::ValeurCanonique;
use crate::schema::{Champs, ErreurSchema, Objet, code_valide, invalide, texte_valide};

/// Longueur maximale d'un identifiant de compte.
pub const COMPTE_MAX: usize = 100;

/// Préfixe de l'origine d'une action du serveur MCP d'administration.
pub const PREFIXE_MCP: &str = "MCP:";

/// Origine d'une action d'administration.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OrigineAction {
    /// Back-office web, compte humain authentifié.
    Backoffice,
    /// Serveur MCP d'administration, au nom du compte de service indiqué (D-MCP-01).
    Mcp(String),
    /// Outil d'exploitation en ligne de commande du serveur (`tilo-catalogue`).
    Cli,
}

impl OrigineAction {
    /// Code canonique : `BACKOFFICE`, `MCP:<compte>` ou `CLI`.
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            OrigineAction::Backoffice => "BACKOFFICE".to_owned(),
            OrigineAction::Mcp(compte) => format!("{PREFIXE_MCP}{compte}"),
            OrigineAction::Cli => "CLI".to_owned(),
        }
    }

    /// Lit un code canonique.
    pub fn depuis_code(code: &str) -> Result<Self, ErreurSchema> {
        match code {
            "BACKOFFICE" => Ok(OrigineAction::Backoffice),
            "CLI" => Ok(OrigineAction::Cli),
            autre => match autre.strip_prefix(PREFIXE_MCP) {
                Some(compte) if compte_valide(compte) => Ok(OrigineAction::Mcp(compte.to_owned())),
                _ => Err(invalide("origine", format!("origine {autre:?} inconnue"))),
            },
        }
    }
}

fn compte_valide(compte: &str) -> bool {
    texte_valide(compte, COMPTE_MAX)
        && compte.trim() == compte
        && !compte.chars().any(char::is_control)
}

/// Auteur d'une action d'administration.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuteurAction {
    /// Identifiant (pseudonyme) du compte qui a déclenché l'action.
    pub compte: String,
    /// Rôle du compte au moment de l'action (`ADMIN`, `GESTIONNAIRE`…).
    pub role: String,
    /// Origine de l'action.
    pub origine: OrigineAction,
    /// Vrai si un second facteur a été vérifié pour cette action (WebAuthn au back-office ;
    /// toujours faux pour le serveur MCP, dont le jeton de service n'est pas un second facteur
    /// interactif, D-MCP-01).
    pub second_facteur: bool,
}

impl AuteurAction {
    /// Construit et valide un auteur.
    pub fn nouveau(
        compte: &str,
        role: &str,
        origine: OrigineAction,
        second_facteur: bool,
    ) -> Result<Self, ErreurSchema> {
        let a = AuteurAction {
            compte: compte.to_owned(),
            role: role.to_owned(),
            origine,
            second_facteur,
        };
        a.valider()?;
        Ok(a)
    }

    /// Contrôles de forme : compte de 1 à 100 caractères sans contrôle, rôle au format code,
    /// origine MCP au nom du même compte.
    pub fn valider(&self) -> Result<(), ErreurSchema> {
        if !compte_valide(&self.compte) {
            return Err(invalide(
                "auteur.compte",
                "1 à 100 caractères, sans contrôle",
            ));
        }
        if !code_valide(&self.role) {
            return Err(invalide(
                "auteur.role",
                format!("code {:?} invalide", self.role),
            ));
        }
        if let OrigineAction::Mcp(c) = &self.origine
            && c != &self.compte
        {
            return Err(invalide(
                "auteur.origine",
                "l'origine MCP doit porter le compte de l'auteur",
            ));
        }
        Ok(())
    }

    /// Valeur canonique (objet fermé).
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("compte", &self.compte)
            .ch("role", &self.role)
            .ch("origine", &self.origine.code())
            .bool("second_facteur", self.second_facteur)
            .fin()
    }

    /// Relit et valide une valeur canonique (strict : champ inconnu refusé).
    pub fn depuis_valeur(v: &ValeurCanonique) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(v.clone(), "auteur")?;
        let compte = c.chaine("compte")?;
        let role = c.chaine("role")?;
        let origine = OrigineAction::depuis_code(&c.chaine("origine")?)?;
        let second_facteur = c.booleen("second_facteur")?;
        c.terminer()?;
        let a = AuteurAction {
            compte,
            role,
            origine,
            second_facteur,
        };
        a.valider()?;
        Ok(a)
    }

    /// Libellé court : `MCP:<compte>` pour le serveur MCP, sinon l'identifiant du compte (forme
    /// de l'auteur texte des événements antérieurs et des journaux techniques).
    #[must_use]
    pub fn libelle(&self) -> String {
        match &self.origine {
            OrigineAction::Mcp(c) => format!("{PREFIXE_MCP}{c}"),
            _ => self.compte.clone(),
        }
    }
}

/// Auteur relu dans des `details` JET : `Ok(None)` s'il est absent, `Err` s'il est mal formé.
pub fn auteur_details(
    details: &BTreeMap<String, ValeurCanonique>,
) -> Result<Option<AuteurAction>, ErreurSchema> {
    details
        .get("auteur")
        .map(AuteurAction::depuis_valeur)
        .transpose()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::canon;
    use proptest::prelude::*;

    #[test]
    fn forme_canonique_et_refus() {
        let a = AuteurAction::nouveau(
            "gestionnaire",
            "GESTIONNAIRE",
            OrigineAction::Backoffice,
            true,
        )
        .unwrap();
        let octets = canon::encoder(&a.en_valeur()).unwrap();
        assert_eq!(
            String::from_utf8(octets).unwrap(),
            r#"{"compte":"gestionnaire","origine":"BACKOFFICE","role":"GESTIONNAIRE","second_facteur":true}"#
        );
        let mcp =
            AuteurAction::nouveau("agent", "ADMIN", OrigineAction::Mcp("agent".into()), false)
                .unwrap();
        assert_eq!(mcp.origine.code(), "MCP:agent");
        assert_eq!(mcp.libelle(), "MCP:agent");
        // Origine MCP au nom d'un autre compte, rôle mal formé, compte vide : refusés.
        assert!(
            AuteurAction::nouveau("agent", "ADMIN", OrigineAction::Mcp("autre".into()), false)
                .is_err()
        );
        assert!(AuteurAction::nouveau("x", "admin", OrigineAction::Cli, false).is_err());
        assert!(AuteurAction::nouveau("", "ADMIN", OrigineAction::Cli, false).is_err());
        // Champ inconnu refusé.
        let mut v = a.en_valeur();
        if let ValeurCanonique::Objet(m) = &mut v {
            m.insert("x".into(), ValeurCanonique::Entier(1));
        }
        assert!(AuteurAction::depuis_valeur(&v).is_err());
        assert!(OrigineAction::depuis_code("MCP:").is_err());
        assert!(OrigineAction::depuis_code("WEB").is_err());
    }

    proptest! {
        #[test]
        fn aller_retour(
            compte in "[a-z0-9][a-z0-9._-]{0,30}",
            role in "[A-Z][A-Z_]{0,20}",
            origine in 0u8..3,
            second_facteur: bool,
        ) {
            let origine = match origine {
                0 => OrigineAction::Backoffice,
                1 => OrigineAction::Mcp(compte.clone()),
                _ => OrigineAction::Cli,
            };
            let a = AuteurAction::nouveau(&compte, &role, origine, second_facteur).unwrap();
            let octets = canon::encoder(&a.en_valeur()).unwrap();
            let relu = AuteurAction::depuis_valeur(&canon::decoder(&octets).unwrap()).unwrap();
            prop_assert_eq!(relu, a);
        }
    }
}
