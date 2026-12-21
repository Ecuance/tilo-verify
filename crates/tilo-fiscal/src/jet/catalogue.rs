// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Catalogue normatif des événements du JET, `code_v = 1` (INA § 6.4, 79 codes ; MS § 3.4.6),
//! plus `REFERENTIEL_PUBLIE` (schema-catalogue-prix § 8.3, D-CAT-20 a : intégré au catalogue
//! `code_v = 1` tant que celui-ci n'est pas gelé, D-INA-02).
//!
//! Pour chaque code : déclencheur, gravités admises (la première est la gravité par défaut),
//! chaînes d'émission autorisées (P poste, W poste virtuel web, S `SRV-<etab>`, A `SRV-A`),
//! enregistrement métier dont il est le miroir (décision D-INA-02 a : miroirs obligatoires, à confirmer par le certificateur) et
//! champs de `details` (`?` = facultatif ; `None` = schéma pas encore formalisé dans la
//! conception, seul un objet est alors exigé). Ajouter un code = incrémenter [`CODE_V`].

use crate::numerotation::NatureSource;

/// Version du catalogue.
pub const CODE_V: u16 = 1;

/// Gravité d'un événement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Gravite {
    /// Information.
    Info,
    /// Alerte.
    Alerte,
    /// Critique.
    Critique,
}

impl Gravite {
    /// Code canonique.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Gravite::Info => "INFO",
            Gravite::Alerte => "ALERTE",
            Gravite::Critique => "CRITIQUE",
        }
    }

    /// Lit un code canonique.
    #[must_use]
    pub fn depuis_code(code: &str) -> Option<Self> {
        match code {
            "INFO" => Some(Gravite::Info),
            "ALERTE" => Some(Gravite::Alerte),
            "CRITIQUE" => Some(Gravite::Critique),
            _ => None,
        }
    }
}

macro_rules! gravite {
    (I) => {
        Gravite::Info
    };
    (A) => {
        Gravite::Alerte
    };
    (C) => {
        Gravite::Critique
    };
}

macro_rules! chaine {
    (P) => {
        NatureSource::Poste
    };
    (W) => {
        NatureSource::Web
    };
    (S) => {
        NatureSource::ServeurEtablissement
    };
    (A) => {
        NatureSource::ServeurAssujetti
    };
}

macro_rules! catalogue {
    ($( $variante:ident = $nom:literal, $declencheur:literal, [$($g:ident),+], [$($c:ident),+], [$($m:literal),*], $details:expr; )+) => {
        /// Codes du catalogue normatif du JET (`code_v = 1`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum CodeJet {
            $(
                #[doc = concat!("`", $nom, "` : ", $declencheur, ".")]
                $variante,
            )+
        }

        impl CodeJet {
            /// Tous les codes, dans l'ordre du catalogue.
            pub const TOUS: &'static [CodeJet] = &[$(CodeJet::$variante),+];

            /// Code canonique (`SCREAMING_SNAKE_CASE`).
            #[must_use]
            pub const fn nom(self) -> &'static str {
                match self { $(CodeJet::$variante => $nom,)+ }
            }

            /// Déclencheur (texte du catalogue).
            #[must_use]
            pub const fn declencheur(self) -> &'static str {
                match self { $(CodeJet::$variante => $declencheur,)+ }
            }

            /// Gravités admises ; la première est la gravité par défaut.
            #[must_use]
            pub const fn gravites_admises(self) -> &'static [Gravite] {
                match self { $(CodeJet::$variante => &[$(gravite!($g)),+],)+ }
            }

            /// Natures de source (chaînes) autorisées à émettre ce code.
            #[must_use]
            pub const fn chaines(self) -> &'static [NatureSource] {
                match self { $(CodeJet::$variante => &[$(chaine!($c)),+],)+ }
            }

            /// Types d'enregistrement métier dont ce code est le miroir (vide sinon).
            #[must_use]
            pub const fn miroir_de(self) -> &'static [&'static str] {
                match self { $(CodeJet::$variante => &[$($m),*],)+ }
            }

            /// Champs de `details`, séparés par des espaces, `?` = facultatif ; `None` si le
            /// schéma n'est pas encore formalisé.
            #[must_use]
            pub const fn schema_details(self) -> Option<&'static str> {
                match self { $(CodeJet::$variante => $details,)+ }
            }
        }
    };
}

catalogue! {
    // 6.4.1 Cycle de vie du logiciel et du poste
    Demarrage = "DEMARRAGE", "premier enregistrement après lancement du processus fiscal", [I, A], [P, S, A], [], Some("arret_anormal version build_hash schema_empreinte_ok verif ntp tete_signataire");
    Arret = "ARRET", "arrêt propre", [I], [P, S], [], Some("motif duree_service_s");
    VersionLogiciel = "VERSION_LOGICIEL", "premier démarrage d'une version différente de celle du dernier enregistrement de la source", [I, A], [P, S, W, A], [], Some("ancienne nouvelle build_hash_sha512 majeure perimetre_fiscal_modifie empreinte_version_majeure version_noyau_fiscal? justification_ref");
    MiseAJour = "MISE_A_JOUR", "processus de mise à jour", [I, C], [P, S], [], Some("phase version_cible signatures_paquet motif");
    MigrationSchema = "MIGRATION_SCHEMA", "migration de schéma (SQLite ou PostgreSQL)", [A], [P, S], [], Some("de vers sha512_script signature_script_valide verif_chaine_avant verif_chaine_apres objets_supprimes operateurs");
    InterventionTechnique = "INTERVENTION_TECHNIQUE", "début et fin d'une intervention technique", [A], [P, S], [], Some("phase intervenant motif ref_support actions acces_distant");
    PeripheriqueErreur = "PERIPHERIQUE_ERREUR", "erreur d'un périphérique ou du signataire", [A, C], [P, S], [], Some("peripherique erreur bloquant");
    ErreurCritique = "ERREUR_CRITIQUE", "erreur non récupérable de la couche fiscale", [C], [P, S, W, A], [], Some("composant code_erreur resume sha512_rapport");
    // 6.4.2 Authentification et habilitations
    Connexion = "CONNEXION", "ouverture d'une session utilisateur", [I], [P, S], [], Some("methode role_effectif terminal");
    Deconnexion = "DECONNEXION", "fin de session utilisateur", [I], [P, S], [], Some("motif");
    EchecConnexion = "ECHEC_CONNEXION", "échec d'authentification", [I, A], [P, S], [], Some("methode identifiant echecs_consecutifs");
    CompteVerrouille = "COMPTE_VERROUILLE", "verrouillage ou déverrouillage d'un compte", [A], [P, S], [], Some("utilisateur action motif duree_s");
    SecretUtilisateurModifie = "SECRET_UTILISATEUR_MODIFIE", "changement de PIN, mot de passe ou badge", [I], [S], [], Some("utilisateur nature par");
    // 6.4.3 Sessions de caisse, fond, espèces, tiroir
    SessionOuverte = "SESSION_OUVERTE", "miroir de SESSION_OUVERTURE", [I, A], [P], ["SESSION_OUVERTURE"], Some("numero_session fond_total fond_par_denomination ecart_avec_fermeture_precedente referentiel_hash");
    SessionFermee = "SESSION_FERMEE", "miroir de SESSION_FERMETURE", [I, A], [P], ["SESSION_FERMETURE"], Some("numero_session attendu compte ecart comptage_effectue forcee_par_z");
    MouvementEspeces = "MOUVEMENT_ESPECES", "miroir de MOUVEMENT_ESPECES", [I, A], [P], ["MOUVEMENT_ESPECES"], Some("nature montant motif justificatif_ref");
    TiroirSansVente = "TIROIR_SANS_VENTE", "ouverture du tiroir hors encaissement", [I, A], [P], [], Some("motif commentaire");
    // 6.4.4 Vente, panier, prix, remises, contre-passations
    LigneSupprimee = "LIGNE_SUPPRIMEE", "suppression ou diminution de lignes d'un panier non validé", [I], [P, W], [], Some("commande lignes provisoire_ref? agregee");
    VenteAbandonnee = "VENTE_ABANDONNEE", "abandon d'un panier ou d'une commande non validée", [I], [P, W], [], Some("commande nb_lignes montant_ttc motif provisoire_ref? tentative_ref?");
    PrixModifie = "PRIX_MODIFIE", "prix unitaire saisi différent du référentiel", [I, A], [P, W], [], Some("ticket_ref ligne article prix_reference prix_applique motif");
    RemiseSeuil = "REMISE_SEUIL", "remise au-delà du seuil paramétré", [A], [P, W], [], Some("ticket_ref portee taux_bp montant seuil motif");
    ContrePassation = "CONTRE_PASSATION", "miroir d'une annulation, d'un retour ou d'une facture d'avoir", [I, A], [P, W, S], ["TICKET", "FACTURE"], Some("correction_ref origine_ref nature type_correction montant_ttc motif_code motif origine_periode_close");
    RetourExcedentaire = "RETOUR_EXCEDENTAIRE", "cumul inter-sources des corrections supérieur à la quantité vendue", [A], [S], [], Some("origine_ref ligne quantite_vendue quantite_corrigee corrections_refs");
    ReconciliationPaiement = "RECONCILIATION_PAIEMENT", "issue donnée à une tentative de paiement restée sans issue", [A], [P, W], [], Some("tentative_ref issue source_information regularisation_ref?");
    // 6.4.5 Impressions et justificatifs
    Duplicata = "DUPLICATA", "miroir d'une impression DUPLICATA", [I], [P, W, S], ["IMPRESSION"], Some("impression_ref document_ref type_document rang motif canal");
    EchecImpression = "ECHEC_IMPRESSION", "miroir d'une impression ECHEC_IMPRESSION ou ECHEC_ENVOI", [A], [P, W], ["IMPRESSION"], Some("document_ref nature canal erreur");
    RapportX = "RAPPORT_X", "impression ou affichage d'un rapport X", [I], [P, S], [], Some("seq_fin_couvert ca_ttc sha512_contenu");
    // 6.4.6 Paramètres, référentiel, horloge
    ParamModifie = "PARAM_MODIFIE", "nouvelle version d'une donnée de référence non fiscale", [I], [S, A, P], [], Some("domaine table id version hash_contenu resume_diff auteur");
    // validation? (D-MCP-02) : objet { mode = MANDAT, politique, politique_v, mention,
    // empreinte_proposition } d'une validation par mandat d'un agent ; absent pour la double
    // validation (validateurs[2]) et pour les événements antérieurs (rétrocompatibilité).
    ParamFiscalModifie = "PARAM_FISCAL_MODIFIE", "nouvelle version d'une donnée de référence fiscale", [A], [S, A], [], Some("domaine table id version hash_contenu resume_diff auteur effet_au validateurs validation?");
    // Hypothèse : jeu_precedent facultatif (absent lors de la première application) ;
    // publication_ref et bascules_futures_nb : compléments de schema-catalogue-prix § 8.3.
    ReferentielApplique = "REFERENTIEL_APPLIQUE", "application d'un jeu de référentiel", [I], [P, W], [], Some("hash_jeu nb_versions jeu_precedent? publication_ref? bascules_futures_nb?");
    // D-CAT-20 a (schema-catalogue-prix § 6.4, § 8.3) : authentifie le jeu publié par le serveur.
    // auteur? : objet AuteurAction (compte, rôle, origine, second facteur), facultatif pour les
    // publications antérieures à son introduction (rétrocompatibilité), toujours présent ensuite.
    ReferentielPublie = "REFERENTIEL_PUBLIE", "publication d'un jeu de référentiel par le serveur", [I], [S], [], Some("perimetre etablissement jeu_hash jeu_precedent? nb_versions nb_nouvelles bascules_futures bascules_futures_nb version_logicielle_min? auteur?");
    ExerciceDefini = "EXERCICE_DEFINI", "définition ou modification d'un exercice", [I], [A], [], Some("exercice_id debut fin version");
    HorlogeAnomalie = "HORLOGE_ANOMALIE", "écart ou recul d'horloge, NTP indisponible", [A], [P, S], [], Some("ecart_ms reference action");
    HeureCorrigee = "HEURE_CORRIGEE", "correction de l'heure confirmée par un responsable", [A], [P, S], [], Some("avant apres source ecart_ms");
    // 6.4.7 Mode formation (chaîne réelle du poste)
    EntreeEcole = "ENTREE_ECOLE", "entrée en mode formation", [I], [P], [], Some("source_formation");
    SortieEcole = "SORTIE_ECOLE", "sortie du mode formation", [I], [P], [], Some("source_formation nb_tickets_formation tete_formation");
    // 6.4.8 Réseau, synchronisation, cohérence des chaînes
    HorsLigne = "HORS_LIGNE", "perte de connexion au serveur au-delà de 60 s", [I], [P], [], Some("depuis nb_en_attente");
    EnLigne = "EN_LIGNE", "retour de la connexion", [I, A], [P], [], Some("duree_hors_ligne_s nb_en_attente");
    SyncOk = "SYNC_OK", "synchronisation réussie (agrégée)", [I], [P], [], Some("lots seq_de seq_a dernier_ack");
    SyncEchec = "SYNC_ECHEC", "échec de synchronisation", [A], [P], [], Some("code attendu_seq? motif");
    TrouDetecte = "TROU_DETECTE", "lot avec de_seq supérieur à dernier_seq + 1", [A], [S], [], Some("source attendu recu");
    ForkDetecte = "FORK_DETECTE", "deux contenus pour un même seq", [C], [S], [], Some("source seq hash_accepte hash_recu quarantaine_id");
    RollbackDetecte = "ROLLBACK_DETECTE", "tête de chaîne en recul", [C], [P, S], [], Some("source tete_constatee tete_attendue preuve");
    PerteDonnees = "PERTE_DONNEES", "constat de perte d'enregistrements", [C], [S], [], Some("source dernier_seq_connu intervalle_perdu estimations responsable");
    SourceBloquee = "SOURCE_BLOQUEE", "blocage d'une source", [C], [S, A], [], Some("source motif evenement_ref");
    SourceDebloquee = "SOURCE_DEBLOQUEE", "levée du blocage après résolution", [A], [S, A], [], Some("source decision responsables evenement_ref");
    SourceRemplacee = "SOURCE_REMPLACEE", "création d'une source successeur", [A], [S], [], Some("ancienne nouvelle tete_ancienne motif");
    // 6.4.9 Intégrité
    VerificationIntegrite = "VERIFICATION_INTEGRITE", "contrôle d'intégrité effectué", [I, C], [P, S], [], Some("portee seq_de seq_a n_enr schema_empreinte resultat");
    AnomalieIntegrite = "ANOMALIE_INTEGRITE", "anomalie d'intégrité (hash, signature, chaîne, invariant…)", [C], [P, S, A], [], Some("nature invariant_id? source seq? detail");
    EchecEcritureJournal = "ECHEC_ECRITURE_JOURNAL", "échec d'écriture d'un enregistrement fiscal", [C], [P, S, W], [], Some("operation_bloquee erreur depuis incidents_recopies");
    DisqueSature = "DISQUE_SATURE", "seuils d'espace disque", [A, C], [P, S], [], Some("libre_octets seuil action");
    SignatureOrpheline = "SIGNATURE_ORPHELINE", "divulgation d'une signature émise mais non validée", [A], [P, S], [], Some("seq hash_orphelin cause");
    AccesBaseAnormal = "ACCES_BASE_ANORMAL", "accès anormal à un objet fiscal de la base", [C], [S, P], [], Some("role commande objet horodatage_journal refusee");
    // 6.4.10 Clôtures
    ClotureEffectuee = "CLOTURE_EFFECTUEE", "miroir des clôtures scellées dans la transaction", [I], [P, W, S, A], ["CLOTURE"], Some("clotures declenchement");
    ClotureDifferee = "CLOTURE_DIFFEREE", "prérequis de clôture non rempli", [A], [P, W, S], [], Some("niveau date_metier motif tentative_n");
    ClotureEchec = "CLOTURE_ECHEC", "échec de clôture", [C], [P, W, S], [], Some("niveau date_metier erreur");
    ClotureRappel = "CLOTURE_RAPPEL", "rappel de clôture manuelle", [I], [P], [], Some("heure_z_auto");
    ClotureEtabIncomplete = "CLOTURE_ETAB_INCOMPLETE", "clôture d'établissement avec sources manquantes", [A], [S], [], Some("date_metier sources_manquantes");
    ClotureRattrapage = "CLOTURE_RATTRAPAGE", "Z tardif inclus en rattrapage", [A], [S], [], Some("z cloture_etab_seq");
    ClotureGroupeeDemandee = "CLOTURE_GROUPEE_DEMANDEE", "clôture groupée demandée", [I], [S], [], Some("sources_contactees reponses");
    CompteursReport = "COMPTEURS_REPORT", "report des perpétuels", [A], [P, S], [], Some("nature source_precedente? perpetuel_reporte declare_par");
    // 6.4.11 Archivage, export, purge (schémas de détails à formaliser : AR § 11.3)
    ArchiveDemandee = "ARCHIVE_DEMANDEE", "demande d'archive", [I], [A], [], None;
    Archive = "ARCHIVE", "miroir de l'enregistrement ARCHIVE", [I], [A], ["ARCHIVE"], Some("nom nature zip_sha512 manifeste_sha512");
    ArchiveDeposee = "ARCHIVE_DEPOSEE", "dépôt d'archive réussi", [I], [A], [], None;
    ArchiveVerifiee = "ARCHIVE_VERIFIEE", "vérification d'un dépôt d'archive", [I, C], [A], [], None;
    ArchiveEchec = "ARCHIVE_ECHEC", "échec d'archivage à une étape", [C], [A], [], None;
    ArchiveRetention = "ARCHIVE_RETENTION", "prolongation de rétention ou legal hold", [A], [A], [], None;
    ArchiveMigree = "ARCHIVE_MIGREE", "migration de format d'archive par ajout", [A], [A], [], None;
    Rehorodatage = "REHORODATAGE", "renouvellement ERS RFC 4998", [I], [A], [], None;
    // Schéma formalisé (INA § 6.4.11, F-FIS-13) : détails recopiés de l'enregistrement EXPORT.
    Export = "EXPORT", "miroir de l'enregistrement EXPORT", [I], [P, S, A], ["EXPORT"], Some("nom finalite format periode manifeste_sha512 auteur");
    PurgeDemandee = "PURGE_DEMANDEE", "demande de purge validée", [A], [A], [], None;
    Purge = "PURGE", "purge exécutée ou suppression d'un segment de poste", [A], [A, P], [], None;
    CleRestitutionRemise = "CLE_RESTITUTION_REMISE", "remise d'une clé de restitution", [A], [A], [], None;
    AncrageEchec = "ANCRAGE_ECHEC", "échec de l'ancrage quotidien", [A], [A], [], None;
    // 6.4.12 Clés, cryptographie, restauration
    CleEnrolement = "CLE_ENROLEMENT", "enrôlement d'une source", [I], [P, S], [], Some("source key_ids empreinte_attestation");
    CleRotation = "CLE_ROTATION", "rotation des clés", [A], [P, S, W, A], [], Some("anciennes nouvelles");
    CleRevoquee = "CLE_REVOQUEE", "révocation d'une clé", [C], [S, A], [], Some("key_id motif revoque_le");
    CertificatEcheance = "CERTIFICAT_ECHEANCE", "certificat de scellement expirant dans moins de 30 jours", [A], [P, S, A], [], Some("key_id valide_au");
    CryptoPolitique = "CRYPTO_POLITIQUE", "miroir de POLITIQUE ; tout changement cryptographique", [A], [A], ["POLITIQUE"], Some("politique_id precedente adr justification_evaluee");
    Restauration = "RESTAURATION", "restauration de sauvegarde ou d'un segment en lecture seule", [C, I], [A, P], [], Some("nature point_restaure tetes_avant dernier_ancrage decision lecture_seule");
}

impl CodeJet {
    /// Lit un code canonique.
    #[must_use]
    pub fn depuis_nom(nom: &str) -> Option<Self> {
        Self::TOUS.iter().copied().find(|c| c.nom() == nom)
    }

    /// Gravité par défaut (première gravité admise).
    #[must_use]
    pub fn gravite_par_defaut(self) -> Gravite {
        self.gravites_admises()
            .first()
            .copied()
            .unwrap_or(Gravite::Critique)
    }

    /// Vrai si une source de cette nature peut émettre ce code (INV-INALT-08). Une source de
    /// formation (`F-*`, base séparée) émet les codes d'un poste, sauf `ENTREE_ECOLE` et
    /// `SORTIE_ECOLE`, qui vont dans la chaîne réelle (INA § 6.3 règle 7 ; hypothèse).
    #[must_use]
    pub fn autorise_pour(self, nature: NatureSource) -> bool {
        match nature {
            NatureSource::Formation => {
                !matches!(self, CodeJet::EntreeEcole | CodeJet::SortieEcole)
                    && self.chaines().contains(&NatureSource::Poste)
            }
            autre => self.chaines().contains(&autre),
        }
    }

    /// Champs de `details` (nom, obligatoire), si le schéma est formalisé.
    #[must_use]
    pub fn champs_details(self) -> Option<Vec<(&'static str, bool)>> {
        self.schema_details().map(|s| {
            s.split_whitespace()
                .map(|c| match c.strip_suffix('?') {
                    Some(nom) => (nom, false),
                    None => (c, true),
                })
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn catalogue_complet_et_coherent() {
        // INA § 6.4 : 79 codes, plus REFERENTIEL_PUBLIE (D-CAT-20).
        assert_eq!(
            CodeJet::TOUS.len(),
            80,
            "INA § 6.4 : 79 codes + REFERENTIEL_PUBLIE"
        );
        let noms: BTreeSet<&str> = CodeJet::TOUS.iter().map(|c| c.nom()).collect();
        assert_eq!(noms.len(), 80, "noms uniques");
        for code in CodeJet::TOUS {
            assert_eq!(CodeJet::depuis_nom(code.nom()), Some(*code));
            assert!(!code.gravites_admises().is_empty());
            assert!(!code.chaines().is_empty());
            assert!(
                code.nom()
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b == b'_')
            );
        }
    }

    #[test]
    fn regles_particulieres() {
        assert_eq!(
            CodeJet::Restauration.gravite_par_defaut(),
            Gravite::Critique
        );
        assert!(CodeJet::Connexion.autorise_pour(NatureSource::Formation));
        assert!(!CodeJet::EntreeEcole.autorise_pour(NatureSource::Formation));
        assert!(CodeJet::EntreeEcole.autorise_pour(NatureSource::Poste));
        assert!(!CodeJet::TrouDetecte.autorise_pour(NatureSource::Poste));
        assert_eq!(CodeJet::ContrePassation.miroir_de(), &["TICKET", "FACTURE"]);
        assert_eq!(
            CodeJet::SyncEchec.champs_details(),
            Some(vec![
                ("code", true),
                ("attendu_seq", false),
                ("motif", true)
            ])
        );
    }
}
