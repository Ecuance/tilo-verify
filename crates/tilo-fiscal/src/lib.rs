// SPDX-License-Identifier: Apache-2.0 OR MIT
//! # tilo-fiscal — noyau de sécurisation fiscale de Tilo (jalon J1)
//!
//! Crate **sans I/O** : aucune dépendance d'IHM, de réseau, de base de données, de fichiers ni
//! d'horloge système. Le temps est toujours passé en paramètre (`temps::Horodatage`). Tout le code
//! fiscal partagé par le poste et le serveur vit ici (CLAUDE.md, « Architecture cible »).
//!
//! Contenu :
//! - [`canon`] : sérialisation canonique `canon_v = 1` (**PROVISOIRE**, non figée), JSON canonique
//!   RFC 8785 restreint (MS § 4.1) ;
//! - [`domaine`] : étiquettes de séparation de domaine et encodage TLV du cadre (MS § 4.2) ;
//! - [`hachage`] : empreintes SHA-512 avec `hash_alg` explicite (ADR 0001) ;
//! - [`numerotation`] : `Seq`, `NumDoc`, identifiants de source, types d'enregistrement ;
//! - [`signature`] : double signature ML-DSA-87 + ECDSA P-384 crypto-agile (production :
//!   `aws-lc-rs` ; contre-vérification : RustCrypto) ;
//! - [`politique`] et [`trousseau`] : politiques de vérification versionnées, clés publiques ;
//! - [`chaine`] : genèse, chaînage par source, scellement et vérification d'une chaîne
//!   (rapport d'anomalies typé, base du futur `tilo-verify`) ;
//! - [`jet`] : journal des événements techniques (catalogue normatif `code_v = 1`) ;
//! - [`merkle`] : arbres de Merkle SHA-512 à séparation de domaine (MS § 4.4) ;
//! - [`schema`] : lecture stricte des canons métier (schéma fermé), sommes bornées ;
//! - [`ticket`] : canon `TICKET` (lignes, TVA, règlements, corrections) en types simples ;
//! - [`cloture`] : canon `CLOTURE` (J, M, exercice), moteur unique de totaux, grand total
//!   perpétuel et recalcul normatif d'une clôture (base de `tilo-verify`) ;
//! - [`session`] : canons des sessions de caisse et des espèces, suivi pur des espèces (INV-CLO-14) ;
//! - [`cumul`] : cumul des corrections sur l'original (INV-INALT-06) ;
//! - [`archive`] : manifeste d'archive et canon `ARCHIVE` (sans écriture du ZIP) ;
//! - [`sceau`] : TBS du manifeste et du ZIP, signature détachée du manifeste et sceau externe
//!   `FR-TILO-SCEAU/1` d'une archive (AR § 9) ;
//! - [`impression`] : canon `IMPRESSION` (original, duplicata, échecs ; gabarit scellé, D-MET-14) ;
//! - [`paiement`] : canon `PAIEMENT_TENTATIVE` (dialogues avec le TPE, réconciliation, aucune
//!   donnée de carte sensible : TECH-PAI-01, F-PAI-04) ;
//! - [`controle`] : contrôles métier par type d'enregistrement (moteur de `tilo-verify`) ;
//! - [`export`] : mise en forme du format d'entrée de `tilo-verify` (export de contrôle) et de son
//!   manifeste ;
//! - [`attestation_export`] : canon de l'enregistrement fiscal `EXPORT` qui atteste un export ;
//! - [`auteur`] : auteur d'une action d'administration (compte, rôle, origine, second facteur).
//!
//! Licence Apache-2.0 OR MIT (ADR 0003) : aucune dépendance vers une crate propriétaire
//! (`tilo-domain` notamment) ; la conversion du modèle métier vit dans `tilo-scellement`.
//!
//! Exigences : LEG-INALT-*, LEG-SECU-*, TECH-JET-*, CLAUDE.md règles 1, 2, 3, 8, 10.

pub mod accuse;
pub mod ancrage;
pub mod archive;
pub mod attestation_export;
pub mod auteur;
pub mod canon;
pub mod chaine;
pub mod cloture;
pub mod controle;
pub mod cumul;
pub mod domaine;
pub mod export;
pub mod hachage;
mod hex;
pub mod impression;
pub mod jet;
pub mod merkle;
pub mod numerotation;
pub mod paiement;
pub mod politique;
pub mod referentiel;
pub mod sceau;
pub mod schema;
pub mod session;
pub mod signature;
pub mod temps;
pub mod ticket;
pub mod trousseau;
