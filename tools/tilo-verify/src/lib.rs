// SPDX-License-Identifier: Apache-2.0 OR MIT
//! # tilo-verify — vérification d'intégrité des chaînes fiscales Tilo
//!
//! Outil **autonome** remis à l'administration fiscale (CLAUDE.md règle 7 ; conception :
//! `docs/conception/archivage.md` § 14, où il est nommé `tilo-verify`). Aucun réseau, aucune
//! base de données, aucun secret : il lit un export (fichiers JSON Lines d'enregistrements scellés,
//! signatures, trousseau de clés publiques, politiques) et produit un rapport en français.
//!
//! La vérification elle-même n'est **pas** réimplémentée ici : elle est déléguée à
//! [`tilo_fiscal::chaine::verifier_chaine`] (chaînage, hash, signatures, politiques ;
//! INV-INALT-01, INV-INALT-03, INV-INALT-10, LEG-SECU) et à [`tilo_fiscal::jet::verifier_journal`]
//! (INV-INALT-09, INV-INALT-14). Construit seul (`cargo build -p tilo-verify`, sources de
//! l'archive), l'outil n'active pas la fonctionnalité `aws-lc` de `tilo-fiscal` : tout passe par
//! RustCrypto, implémentation indépendante de celle qui a produit les preuves (archivage.md § 14).
//! Lié à une crate de production (archiveur, contrôleur), il exige l'accord de `aws-lc-rs` et de
//! RustCrypto (MS § 12.5).
//!
//! Licence : Apache-2.0 OR MIT (ADR 0003, D-STO-13). Ne dépend que de `tilo-fiscal` (même
//! licence) et de crates génériques permissives.
//!
//! Modules :
//! - [`lecture`] : lecture du format d'export MVP (voir le README de l'outil) ;
//! - [`verification`] : orchestration de la vérification par source ;
//! - [`rapport`] : rapport typé, rendu texte français et JSON ;
//! - [`zip`] : lecture stricte du conteneur `FR-TILO-ZIP/1` ;
//! - [`horodatage`] : jetons d'horodatage RFC 3161 (extraction, vérification) ;
//! - [`archive`] : vérification complète d'une archive `FR-TILO-ARCHIVE/1` et de son sceau ;
//! - [`ers`] : preuves de conservation RFC 4998 (`EvidenceRecord` DER), lecture et vérification ;
//! - [`serie`] : vérification d'une série d'archives d'exercice (`tilo-verify dossier`).

pub mod ancrage;
pub mod archive;
pub mod ers;
pub mod horodatage;
pub mod lecture;
pub mod rapport;
pub mod serie;
pub mod verification;
pub mod zip;
