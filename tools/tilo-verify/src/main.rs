// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Binaire `tilo-verify` : vérification d'intégrité d'un export de chaînes fiscales Tilo
//! (`tilo-verify export`), d'une archive `FR-TILO-ARCHIVE/1` (`tilo-verify archive`) ou d'une
//! série d'archives d'exercice (`tilo-verify dossier`).
//!
//! Codes de sortie (archivage.md § 14.4, voir le README) : 0 conforme, 1 anomalie d'intégrité,
//! 2 incomplet (entrée manquante), 3 conforme avec avertissements, 4 format non pris en charge,
//! 64 erreur d'utilisation, 70 erreur interne. En cas de cumul, le plus grave l'emporte.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use tilo_fiscal::hachage::Empreinte512;
use tilo_verify::ancrage::controler_ancrage;
use tilo_verify::archive::{OptionsArchive, verifier_fichier_archive};
use tilo_verify::lecture::{ErreurLecture, Fichiers, analyser_tete};
use tilo_verify::rapport::Rapport;
use tilo_verify::serie::verifier_dossier;
use tilo_verify::verification::{Options, verifier_export};

/// Outil autonome de vérification d'intégrité des chaînes fiscales Tilo (sans réseau ni base).
#[derive(Parser)]
#[command(name = "tilo-verify", version)]
struct Cli {
    #[command(subcommand)]
    commande: Commande,
}

#[derive(Subcommand)]
enum Commande {
    /// Vérifie un export JSONL d'enregistrements scellés (une ou plusieurs sources).
    Export(ArgsExport),
    /// Vérifie une archive FR-TILO-ARCHIVE/1 complète (ZIP, manifeste, signatures, horodatages,
    /// Merkle, chaînes) et son sceau externe (.zip.sha512, .zip.sig, .zip.tsr, .zip.ers.<n>)
    /// s'il est à côté.
    Archive(ArgsArchive),
    /// Vérifie une série d'archives d'exercice d'un répertoire : chaque archive, puis
    /// numérotation, chaînage archive_precedente, continuité par source et du grand total
    /// perpétuel.
    Dossier(ArgsDossier),
}

#[derive(Args)]
struct ArgsDossier {
    /// Répertoire contenant les archives (*-A-<rang>.zip) et leurs compagnons.
    repertoire: PathBuf,
    /// Ancre de confiance externe (TILO-VERIFY-ANCRE/1).
    #[arg(long, value_name = "FICHIER")]
    ancre: Option<PathBuf>,
    /// SHA-512 (hexadécimal) d'un certificat de TSA reconnu, obtenu hors archive (répétable).
    #[arg(long = "tsa-certificat", value_name = "SHA512")]
    tsa_certificats: Vec<String>,
    /// Rapport au format JSON au lieu du texte français.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ArgsArchive {
    /// Fichier ZIP de l'archive (archive-<siren>-<exercice>-<nature>-<n>.zip).
    zip: PathBuf,
    /// Ancre de confiance externe (TILO-VERIFY-ANCRE/1) : empreintes des clés publiques connues
    /// hors archive ; sans elle, l'origine des clés n'est pas établie (code 3).
    #[arg(long, value_name = "FICHIER")]
    ancre: Option<PathBuf>,
    /// SHA-512 (hexadécimal) d'un certificat de TSA reconnu, obtenu hors archive (répétable) :
    /// établit l'origine des jetons RFC 3161 ; un jeton d'une autre TSA est alors une anomalie.
    #[arg(long = "tsa-certificat", value_name = "SHA512")]
    tsa_certificats: Vec<String>,
    /// Ignorer les fichiers compagnons (.zip.sha512, .zip.sig, .zip.tsr) même présents.
    #[arg(long)]
    sans_compagnons: bool,
    /// Rapport au format JSON au lieu du texte français.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct ArgsExport {
    /// Répertoire d'export : sources.json, trousseau.json, donnees/enregistrements*.jsonl,
    /// donnees/signatures*.jsonl, politiques/*.json (facultatif).
    repertoire: Option<PathBuf>,
    /// Fichier d'enregistrements JSONL (répétable ; remplace ceux du répertoire).
    #[arg(long = "enregistrements", value_name = "FICHIER")]
    enregistrements: Vec<PathBuf>,
    /// Fichier de signatures JSONL (répétable ; remplace ceux du répertoire).
    #[arg(long = "signatures", value_name = "FICHIER")]
    signatures: Vec<PathBuf>,
    /// Trousseau de clés publiques (TILO-VERIFY-TROUSSEAU/1).
    #[arg(long, value_name = "FICHIER")]
    trousseau: Option<PathBuf>,
    /// Déclaration des sources : genèse, reprise, tête attendue (TILO-VERIFY-SOURCES/1).
    #[arg(long, value_name = "FICHIER")]
    sources: Option<PathBuf>,
    /// Politique supplémentaire (TILO-VERIFY-POLITIQUE/1, répétable ; remplace politiques/).
    #[arg(long = "politique", value_name = "FICHIER")]
    politiques: Vec<PathBuf>,
    /// N'utiliser que les politiques fournies (sans POL-FR-2027-1 ni POL-FR-ECOLE-2027-1).
    #[arg(long)]
    sans_politiques_integrees: bool,
    /// Tête attendue d'une source, SOURCE=SEQ:HASH (répétable) : détecte une troncature.
    #[arg(long = "tete", value_name = "SOURCE=SEQ:HASH")]
    tetes: Vec<String>,
    /// Exiger une tête attendue pour chaque source (sinon erreur, code 2).
    #[arg(long)]
    exiger_tete: bool,
    /// Ancre de confiance externe (TILO-VERIFY-ANCRE/1) : empreintes des clés publiques connues
    /// hors export ; toute clé du trousseau doit y figurer.
    #[arg(long, value_name = "FICHIER")]
    ancre: Option<PathBuf>,
    /// Ancrage externe TILO-ANCRAGE/1 (F-FIS-15) : l'enregistrement ancré de chaque source doit
    /// être présent avec le même hash (queue tronquée ou réécrite détectée). Le jeton RFC 3161
    /// `<FICHIER>.tsr` est vérifié s'il est à côté.
    #[arg(long, value_name = "FICHIER")]
    ancrage: Option<PathBuf>,
    /// Rapport au format JSON au lieu du texte français.
    #[arg(long)]
    json: bool,
}

/// Code de sortie d'une erreur interne de l'outil (archivage.md § 14.4).
const CODE_INTERNE: u8 = 70;
/// Code de sortie d'une erreur d'utilisation (archivage.md § 14.4).
const CODE_USAGE: u8 = 64;

fn executer(commande: &Commande) -> Result<(String, u8), (u8, String)> {
    match commande {
        Commande::Export(args) => executer_export(args),
        Commande::Archive(args) => executer_archive(args),
        Commande::Dossier(args) => executer_dossier(args),
    }
    .map_err(|e| (e.code_sortie(), e.to_string()))
}

fn rendre(rapport: &Rapport, json: bool) -> (String, u8) {
    if json {
        match rapport.en_json() {
            Ok(mut j) => {
                j.push('\n');
                (j, rapport.code_sortie())
            }
            Err(e) => (
                format!("erreur interne : rapport JSON : {e}\n"),
                CODE_INTERNE,
            ),
        }
    } else {
        (rapport.en_texte(), rapport.code_sortie())
    }
}

fn executer_archive(args: &ArgsArchive) -> Result<(String, u8), ErreurLecture> {
    let mut options = OptionsArchive {
        ancre: args.ancre.clone(),
        sans_compagnons: args.sans_compagnons,
        ..OptionsArchive::default()
    };
    for h in &args.tsa_certificats {
        let e = Empreinte512::depuis_hex(h)
            .map_err(|e| ErreurLecture::Usage(format!("--tsa-certificat {h} : {e}")))?;
        options.tsa_certificats.insert(e);
    }
    let rapport = verifier_fichier_archive(&args.zip, &options)?;
    Ok(rendre(&rapport, args.json))
}

fn executer_dossier(args: &ArgsDossier) -> Result<(String, u8), ErreurLecture> {
    let mut options = OptionsArchive {
        ancre: args.ancre.clone(),
        ..OptionsArchive::default()
    };
    for h in &args.tsa_certificats {
        let e = Empreinte512::depuis_hex(h)
            .map_err(|e| ErreurLecture::Usage(format!("--tsa-certificat {h} : {e}")))?;
        options.tsa_certificats.insert(e);
    }
    let rapport = verifier_dossier(&args.repertoire, &options)?;
    if args.json {
        return Ok(match rapport.en_json() {
            Ok(mut j) => {
                j.push('\n');
                (j, rapport.code_sortie)
            }
            Err(e) => (
                format!("erreur interne : rapport JSON : {e}\n"),
                CODE_INTERNE,
            ),
        });
    }
    Ok((rapport.en_texte(), rapport.code_sortie))
}

fn executer_export(args: &ArgsExport) -> Result<(String, u8), ErreurLecture> {
    let mut fichiers = match &args.repertoire {
        Some(r) => Fichiers::depuis_repertoire(r)?,
        None => Fichiers {
            politiques_integrees: true,
            ..Fichiers::default()
        },
    };
    if !args.enregistrements.is_empty() {
        fichiers.enregistrements.clone_from(&args.enregistrements);
    }
    if !args.signatures.is_empty() {
        fichiers.signatures.clone_from(&args.signatures);
    }
    if args.trousseau.is_some() {
        fichiers.trousseau.clone_from(&args.trousseau);
    }
    if args.sources.is_some() {
        fichiers.sources.clone_from(&args.sources);
    }
    if !args.politiques.is_empty() {
        fichiers.politiques.clone_from(&args.politiques);
    }
    fichiers.politiques_integrees = !args.sans_politiques_integrees;
    fichiers.ancre.clone_from(&args.ancre);

    let mut options = Options {
        exiger_tete: args.exiger_tete,
        ..Options::default()
    };
    for texte in &args.tetes {
        let (source, tete) = analyser_tete(texte)?;
        if options.tetes.insert(source.clone(), tete).is_some() {
            return Err(ErreurLecture::Usage(format!(
                "--tete donnée deux fois pour {source}"
            )));
        }
    }

    let export = fichiers.lire()?;
    let mut rapport = verifier_export(&export, &options)?;
    if let Some(chemin) = &args.ancrage {
        let io = |erreur| ErreurLecture::Io {
            chemin: chemin.display().to_string(),
            erreur,
        };
        let texte = std::fs::read_to_string(chemin).map_err(io)?;
        let mut tsr = chemin.clone().into_os_string();
        tsr.push(".tsr");
        let jeton = std::fs::read(PathBuf::from(tsr)).ok();
        controler_ancrage(&export, &texte, jeton.as_deref(), &mut rapport);
    }
    Ok(rendre(&rapport, args.json))
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            // --help et --version : succès ; erreur d'arguments : code 64.
            return if e.use_stderr() {
                ExitCode::from(CODE_USAGE)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match executer(&cli.commande) {
        Ok((sortie, code)) => {
            let mut stdout = std::io::stdout().lock();
            if stdout
                .write_all(sortie.as_bytes())
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return ExitCode::from(CODE_INTERNE);
            }
            ExitCode::from(code)
        }
        Err((code, e)) => {
            let _ = writeln!(std::io::stderr(), "tilo-verify : erreur : {e}");
            ExitCode::from(code)
        }
    }
}
