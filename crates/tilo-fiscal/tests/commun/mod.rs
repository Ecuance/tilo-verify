// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Banc d'essai commun aux tests d'intégration : clés générées en mémoire, trousseau, politiques.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tilo_fiscal::canon::{self, ValeurCanonique};
use tilo_fiscal::chaine::{
    ContexteVerification, EnregistrementScelle, EtatChaine, ParametresGenese, RapportVerification,
    TeteAttendue, genese, verifier_chaine,
};
use tilo_fiscal::hachage::{AlgoHachage, Empreinte512};
use tilo_fiscal::jet::{CodeJet, EvenementJet, VersionLogicielle, sceller_evenement};
use tilo_fiscal::numerotation::{PolitiqueId, Siren, SourceId, TypeEnr};
use tilo_fiscal::politique::{PolitiqueVerification, RegistrePolitiques};
use tilo_fiscal::signature::{
    AlgId, Signataire, SignataireEcdsaP384, SignataireMlDsa87, Verificateur, VerificateurCroise,
    VerificateurEcdsaP384AwsLc, VerificateurMlDsa87AwsLc,
};
use tilo_fiscal::temps::{DateMetier, Horodatage};
use tilo_fiscal::trousseau::{CleVerification, Trousseau};

/// Politique de test identique à POL-FR-2027-1 sous un autre identifiant (même rang).
pub fn politique_test_2() -> PolitiqueVerification {
    PolitiqueVerification::nouvelle(
        PolitiqueId::nouveau("POL-TEST-2").unwrap(),
        1,
        vec![AlgoHachage::SHA512],
        vec![1],
        vec![AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384],
        vec![AlgId::ML_DSA_87, AlgId::ECDSA_P384_SHA384],
        false,
        120_000,
    )
    .unwrap()
}

pub fn version(semver: &str) -> VersionLogicielle {
    VersionLogicielle::nouvelle(&format!("{semver}+{}", "ab".repeat(64))).unwrap()
}

pub fn horodatage(ms: i64) -> Horodatage {
    Horodatage::depuis_ms_unix(ms).unwrap()
}

pub fn date() -> DateMetier {
    DateMetier::nouvelle(2027, 1, 15).unwrap()
}

/// Instant de référence : 2027-01-15T10:42:07.123Z.
pub const T0: i64 = 1_800_009_727_123;

pub fn ticket(n: i64) -> Vec<u8> {
    canon::encoder(&ValeurCanonique::objet([
        ("t", ValeurCanonique::chaine("TICKET")),
        ("v", ValeurCanonique::Entier(1)),
        ("numero", ValeurCanonique::Entier(n)),
        ("montant_ttc", ValeurCanonique::Entier(n * 125)),
        ("libelle", ValeurCanonique::chaine("Café crème")),
    ]))
    .unwrap()
}

pub struct Banc {
    pub pq: SignataireMlDsa87,
    pub cl: SignataireEcdsaP384,
    pub trousseau: Trousseau,
    pub politiques: RegistrePolitiques,
    pub politique: PolitiqueVerification,
    pub source: SourceId,
    pub genese: Empreinte512,
    pub croises: Vec<VerificateurCroise>,
}

impl Banc {
    pub fn nouveau(source: &str) -> Self {
        let source = SourceId::nouveau(source).unwrap();
        let pq = SignataireMlDsa87::generer().unwrap();
        let cl = SignataireEcdsaP384::generer().unwrap();
        let mut trousseau = Trousseau::new();
        trousseau
            .ajouter(CleVerification::depuis_signataire(
                &pq,
                Some(source.clone()),
            ))
            .unwrap();
        trousseau
            .ajouter(CleVerification::depuis_signataire(
                &cl,
                Some(source.clone()),
            ))
            .unwrap();
        let mut politiques = RegistrePolitiques::par_defaut();
        politiques.ajouter(politique_test_2()).unwrap();
        let politique = if source.mode() == tilo_fiscal::domaine::Mode::Formation {
            PolitiqueVerification::pol_fr_ecole_2027_1()
        } else {
            PolitiqueVerification::pol_fr_2027_1()
        };
        let genese = genese(&ParametresGenese {
            siren: Siren::nouveau("123456789").unwrap(),
            source_id: source.clone(),
            key_id_pq: pq.key_id(),
            key_id_cl: cl.key_id(),
            tete_source_precedente: None,
        })
        .unwrap();
        Banc {
            pq,
            cl,
            trousseau,
            politiques,
            politique,
            source,
            genese,
            croises: tilo_fiscal::signature::verificateurs_croises(),
        }
    }

    pub fn etat_initial(&self) -> EtatChaine {
        EtatChaine::depuis_genese(self.source.clone(), self.genese)
    }

    pub fn signataires(&self) -> [&dyn Signataire; 2] {
        [&self.pq, &self.cl]
    }

    /// Vérification différentielle complète (aws-lc-rs + RustCrypto).
    pub fn verifier(
        &self,
        enregistrements: &[EnregistrementScelle],
        tete: Option<&TeteAttendue>,
    ) -> RapportVerification {
        let verificateurs: Vec<&dyn Verificateur> = self
            .croises
            .iter()
            .map(|v| v as &dyn Verificateur)
            .collect();
        let contexte = ContexteVerification {
            politiques: &self.politiques,
            trousseau: &self.trousseau,
            verificateurs: &verificateurs,
        };
        verifier_chaine(&self.etat_initial(), enregistrements, &contexte, tete)
    }

    /// Vérification rapide (aws-lc-rs seul), pour les tests de propriétés.
    pub fn verifier_rapide(&self, enregistrements: &[EnregistrementScelle]) -> RapportVerification {
        let verificateurs: [&dyn Verificateur; 2] =
            [&VerificateurMlDsa87AwsLc, &VerificateurEcdsaP384AwsLc];
        let contexte = ContexteVerification {
            politiques: &self.politiques,
            trousseau: &self.trousseau,
            verificateurs: &verificateurs,
        };
        verifier_chaine(&self.etat_initial(), enregistrements, &contexte, None)
    }

    pub fn demarrage(&self, ms: i64, semver: &str) -> EvenementJet {
        EvenementJet::nouveau(
            CodeJet::Demarrage,
            horodatage(ms),
            date(),
            self.source.clone(),
            "Caisse 3",
            version(semver),
        )
        .avec_detail("arret_anormal", ValeurCanonique::Booleen(false))
        .avec_detail("version", ValeurCanonique::chaine(semver))
        .avec_detail("build_hash", ValeurCanonique::chaine(&"ab".repeat(64)))
        .avec_detail("schema_empreinte_ok", ValeurCanonique::Booleen(true))
        .avec_detail(
            "verif",
            ValeurCanonique::objet([("resultat", ValeurCanonique::chaine("OK"))]),
        )
        .avec_detail(
            "ntp",
            ValeurCanonique::objet([("ecart_ms", ValeurCanonique::Entier(12))]),
        )
        .avec_detail(
            "tete_signataire",
            ValeurCanonique::objet([("seq", ValeurCanonique::Entier(0))]),
        )
    }

    pub fn connexion(&self, ms: i64, semver: &str) -> EvenementJet {
        EvenementJet::nouveau(
            CodeJet::Connexion,
            horodatage(ms),
            date(),
            self.source.clone(),
            "Caisse 3",
            version(semver),
        )
        .avec_detail("methode", ValeurCanonique::chaine("PIN"))
        .avec_detail("role_effectif", ValeurCanonique::chaine("CAISSIER"))
        .avec_detail("terminal", ValeurCanonique::chaine("P03"))
    }

    pub fn version_logiciel(&self, ms: i64, ancienne: &str, nouvelle: &str) -> EvenementJet {
        EvenementJet::nouveau(
            CodeJet::VersionLogiciel,
            horodatage(ms),
            date(),
            self.source.clone(),
            "Caisse 3",
            version(nouvelle),
        )
        .avec_detail("ancienne", ValeurCanonique::chaine(ancienne))
        .avec_detail("nouvelle", ValeurCanonique::chaine(nouvelle))
        .avec_detail(
            "build_hash_sha512",
            ValeurCanonique::chaine(&"ab".repeat(64)),
        )
        .avec_detail("majeure", ValeurCanonique::Booleen(false))
        .avec_detail("perimetre_fiscal_modifie", ValeurCanonique::Booleen(false))
        .avec_detail("empreinte_version_majeure", ValeurCanonique::chaine("0"))
        .avec_detail(
            "justification_ref",
            ValeurCanonique::chaine("ATTESTATION-0"),
        )
    }

    pub fn sceller_jet(
        &self,
        etat: &mut EtatChaine,
        evenement: &EvenementJet,
    ) -> EnregistrementScelle {
        let enr = sceller_evenement(etat, evenement, &self.politique, &self.signataires()).unwrap();
        etat.avancer(&enr, &self.politique).unwrap();
        enr
    }

    pub fn sceller_ticket(&self, etat: &mut EtatChaine, n: i64) -> EnregistrementScelle {
        let enr = etat
            .sceller(
                TypeEnr::TICKET,
                ticket(n),
                &self.politique,
                &self.signataires(),
            )
            .unwrap();
        etat.avancer(&enr, &self.politique).unwrap();
        enr
    }

    /// Chaîne type : DEMARRAGE, CONNEXION, puis tickets.
    pub fn chaine(&self, nb_tickets: i64) -> Vec<EnregistrementScelle> {
        let mut etat = self.etat_initial();
        let mut enregistrements = vec![
            self.sceller_jet(&mut etat, &self.demarrage(T0, "0.1.0")),
            self.sceller_jet(&mut etat, &self.connexion(T0 + 1000, "0.1.0")),
        ];
        for n in 1..=nb_tickets {
            enregistrements.push(self.sceller_ticket(&mut etat, n));
        }
        enregistrements
    }
}
