// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Trousseau de clés publiques de vérification (PKI parallèles, MS § 5.1).
//!
//! Une clé est identifiée par `key_id = SHA-512(SPKI DER)`. Elle peut être restreinte à une
//! source (clé d'enrôlement d'un poste). La validité des certificats à la date de l'enregistrement
//! et la révocation (MS § 4.3 point 4) restent à implémenter avec la PKI.

use std::collections::BTreeMap;

use crate::numerotation::SourceId;
use crate::signature::{AlgId, KeyId, Signataire};

/// Clé publique de vérification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleVerification {
    key_id: KeyId,
    alg_id: AlgId,
    spki_der: Vec<u8>,
    source_id: Option<SourceId>,
}

impl CleVerification {
    /// Construit une clé ; `key_id` est calculé depuis le SPKI DER.
    #[must_use]
    pub fn nouvelle(alg_id: AlgId, spki_der: Vec<u8>, source_id: Option<SourceId>) -> Self {
        CleVerification {
            key_id: KeyId::depuis_spki_der(&spki_der),
            alg_id,
            spki_der,
            source_id,
        }
    }

    /// Clé publique d'un signataire.
    #[must_use]
    pub fn depuis_signataire(signataire: &dyn Signataire, source_id: Option<SourceId>) -> Self {
        Self::nouvelle(
            signataire.alg_id(),
            signataire.spki_der().to_vec(),
            source_id,
        )
    }

    /// Identifiant.
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Algorithme.
    #[must_use]
    pub const fn alg_id(&self) -> AlgId {
        self.alg_id
    }

    /// Clé publique SPKI DER.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Source à laquelle la clé est restreinte, le cas échéant.
    #[must_use]
    pub const fn source_id(&self) -> Option<&SourceId> {
        self.source_id.as_ref()
    }

    /// Vrai si la clé peut signer pour cet algorithme et cette source.
    #[must_use]
    pub fn autorise(&self, alg_id: AlgId, source_id: &SourceId) -> bool {
        self.alg_id == alg_id && self.source_id.as_ref().is_none_or(|s| s == source_id)
    }
}

/// Erreur du trousseau.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurTrousseau {
    /// Clé déjà présente.
    #[error("clé {key_id} déjà présente dans le trousseau")]
    Doublon {
        /// Identifiant.
        key_id: KeyId,
    },
}

/// Ensemble des clés publiques connues.
#[derive(Clone, Debug, Default)]
pub struct Trousseau {
    cles: BTreeMap<KeyId, CleVerification>,
}

impl Trousseau {
    /// Trousseau vide.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ajoute une clé ; refuse un doublon.
    pub fn ajouter(&mut self, cle: CleVerification) -> Result<(), ErreurTrousseau> {
        if self.cles.contains_key(&cle.key_id) {
            return Err(ErreurTrousseau::Doublon { key_id: cle.key_id });
        }
        self.cles.insert(cle.key_id, cle);
        Ok(())
    }

    /// Clé d'identifiant donné.
    #[must_use]
    pub fn obtenir(&self, key_id: &KeyId) -> Option<&CleVerification> {
        self.cles.get(key_id)
    }
}
