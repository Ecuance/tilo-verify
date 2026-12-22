// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Canon `PAIEMENT_TENTATIVE` (`PaiementTentativeCanonV1`, MS § 3.4.4, § 6.4 ; F-PAI-04 ;
//! D-INT-01, D-INT-02) : trace scellée de chaque dialogue avec un terminal de paiement
//! électronique (TPE), **y compris en cas de panne**.
//!
//! Cycle d'une tentative (une `transaction_id` unique, clé d'idempotence envoyée au TPE) :
//! 1. `INITIEE` est scellée **avant** l'envoi du montant au TPE (MS § 6.4 étape 1) ;
//! 2. l'issue est une nouvelle écriture qui cite l'initiale (`initiale`, référence
//!    cryptographique) : `ACCEPTEE` (numéro d'autorisation obligatoire, D-INT-02), `REFUSEE`,
//!    `ANNULEE`, `ABANDONNEE` ou `INCONNUE` (réconciliation impossible, motif obligatoire) ;
//! 3. une tentative `INITIEE` sans issue au redémarrage impose la réconciliation (interrogation du
//!    TPE, JET `RECONCILIATION_PAIEMENT`) : **aucun double débit** n'est possible, la même
//!    `transaction_id` est rejouée et jamais une nouvelle.
//!
//! Données de carte (TECH-PAI-01, CNIL délibération n° 2018-303, RGPD art. 5.1 c, PCI DSS v4.0.1
//! exigences 3.3.1 et 3.4.1) : **jamais de numéro de carte complet** (PAN), ni de piste, ni de
//! cryptogramme, ni de PIN. Seuls les **quatre derniers chiffres** du PAN, la marque, l'AID et le
//! mode de lecture peuvent figurer dans le canon ; tout texte contenant une suite de 13 chiffres
//! ou plus (PAN probable) est refusé avant scellement, à l'ingestion et par `tilo-verify`.
//!
//! `canon_v = 1` **provisoire** (D-CERT-03).

use crate::canon::{self, CANON_V, ValeurCanonique};
use crate::chaine::{EnregistrementScelle, ErreurScellement, EtatChaine};
use crate::domaine::Mode;
use crate::jet::{RefOperateur, VersionLogicielle};
use crate::numerotation::{NumDoc, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::schema::{Champs, ErreurSchema, Objet, code_valide, invalide, texte_valide};
use crate::signature::Signataire;
use crate::temps::{DateMetier, Horodatage};
use crate::ticket::{
    Etablissement, LONGUEUR_MAX_TEXTE, RefDocument, enumeration, lire_enum, lire_operateur,
    valeur_operateur,
};

/// Plus courte suite de chiffres considérée comme un numéro de carte probable (ISO/IEC 7812 :
/// PAN de 13 à 19 chiffres).
pub const CHIFFRES_PAN_MIN: usize = 13;

/// Montant maximal d'une tentative, en centimes (garde-fou de forme : 10 000 000,00 €).
pub const MONTANT_MAX_CENTIMES: i64 = 1_000_000_000;

enumeration!(
    /// Phase d'une tentative de paiement (MS § 3.4.4 ; `ACCEPTEE` : D-INT-02).
    PhaseTentative {
        /// Écrite avant l'envoi du montant au TPE.
        Initiee = "INITIEE",
        /// Acceptée par le TPE (numéro d'autorisation obligatoire).
        Acceptee = "ACCEPTEE",
        /// Refusée par le TPE ou l'émetteur.
        Refusee = "REFUSEE",
        /// Annulée (par le client, l'opérateur, ou annulation d'une tentative acceptée).
        Annulee = "ANNULEE",
        /// Abandonnée avant toute réponse du TPE (TPE injoignable, montant jamais présenté).
        Abandonnee = "ABANDONNEE",
        /// Issue inconnue après réconciliation impossible (motif obligatoire).
        Inconnue = "INCONNUE",
    }
);

impl PhaseTentative {
    /// Vrai pour une issue (toute phase autre que `INITIEE`).
    #[must_use]
    pub const fn est_issue(self) -> bool {
        !matches!(self, PhaseTentative::Initiee)
    }
}

enumeration!(
    /// Sens de la tentative : encaissement ou remboursement (INA § 4.9 règle 11).
    SensPaiement {
        /// Débit du client (encaissement).
        Debit = "DEBIT",
        /// Remboursement (crédit du client).
        Remboursement = "REMBOURSEMENT",
    }
);

enumeration!(
    /// Mode de lecture de la carte rapporté par le TPE.
    ModeLecture {
        /// Puce avec contact.
        Contact = "CONTACT",
        /// Sans contact.
        SansContact = "SANS_CONTACT",
        /// Piste (repli).
        Piste = "PISTE",
        /// Saisie manuelle sur le TPE (vente à distance).
        Manuel = "MANUEL",
    }
);

/// Terminal cité (référentiel `terminal_paiement_version`, REF § 4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalRef {
    /// Code du terminal (référentiel).
    pub code: String,
    /// Protocole de dialogue (`SIMULE`, `TILO_SIM`, `CAISSE_AP`, `NEXO`…).
    pub protocole: String,
    /// Terminal de test (formation, démonstration) : aucun débit réel.
    pub mode_test: bool,
}

impl TerminalRef {
    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("code", &self.code)
            .ch("protocole", &self.protocole)
            .bool("mode_test", self.mode_test)
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let t = TerminalRef {
            code: c.chaine("code")?,
            protocole: c.chaine("protocole")?,
            mode_test: c.booleen("mode_test")?,
        };
        c.terminer()?;
        Ok(t)
    }
}

/// Données **non sensibles** de la carte (TECH-PAI-01) : jamais le PAN complet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarteMasquee {
    /// Marque ou réseau (`CB`, `VISA`, `MASTERCARD`…).
    pub marque: Option<String>,
    /// Quatre derniers chiffres du PAN, exactement.
    pub quatre_derniers: Option<String>,
    /// Identifiant de l'application carte (AID, hexadécimal, 10 à 32 caractères).
    pub aid: Option<String>,
    /// Mode de lecture.
    pub mode_lecture: Option<ModeLecture>,
}

impl CarteMasquee {
    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .opt_ch("marque", self.marque.as_deref())
            .opt_ch("quatre_derniers", self.quatre_derniers.as_deref())
            .opt_ch("aid", self.aid.as_deref())
            .opt_ch("mode_lecture", self.mode_lecture.map(ModeLecture::code))
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let mode_lecture = match c.chaine_opt("mode_lecture")? {
            None => None,
            Some(t) => {
                Some(ModeLecture::depuis_code(&t).ok_or_else(|| invalide("mode_lecture", t))?)
            }
        };
        let r = CarteMasquee {
            marque: c.chaine_opt("marque")?,
            quatre_derniers: c.chaine_opt("quatre_derniers")?,
            aid: c.chaine_opt("aid")?,
            mode_lecture,
        };
        c.terminer()?;
        Ok(r)
    }

    /// Contrôle TECH-PAI-01 : quatre chiffres exactement, AID hexadécimal, aucun PAN.
    pub fn valider(&self) -> Result<(), ErreurPaiement> {
        exiger(
            self.quatre_derniers
                .as_deref()
                .is_none_or(|q| q.len() == 4 && q.bytes().all(|b| b.is_ascii_digit())),
            "TECH-PAI-01",
            "seuls les quatre derniers chiffres de la carte peuvent être conservés",
        )?;
        exiger(
            self.aid.as_deref().is_none_or(|a| {
                (10..=32).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_hexdigit())
            }),
            "TECH-PAI-01",
            "AID : 10 à 32 caractères hexadécimaux",
        )?;
        exiger(
            self.marque
                .as_deref()
                .is_none_or(|m| texte_valide(m, 32) && !contient_numero_carte(m)),
            "TECH-PAI-01",
            "marque de la carte",
        )
    }
}

/// Vrai si `texte` contient un **numéro de carte probable** (TECH-PAI-01) : une suite d'au moins
/// [`CHIFFRES_PAN_MIN`] chiffres (espaces, tirets et points ignorés) qui est soit isolée (non
/// collée à une lettre), soit collée à une lettre mais valide au sens de Luhn (ISO/IEC 7812-1).
/// Un identifiant alphanumérique comme l'AID `A0000000421010` n'est donc pas un PAN. Un tel
/// texte est **interdit** dans tout canon.
#[must_use]
pub fn contient_numero_carte(texte: &str) -> bool {
    let car: Vec<char> = texte.chars().collect();
    let mut i = 0usize;
    while i < car.len() {
        let Some(&c) = car.get(i) else { break };
        if !c.is_ascii_digit() {
            i = i.saturating_add(1);
            continue;
        }
        let debut = i;
        let mut chiffres = String::new();
        let mut fin = i;
        while let Some(&x) = car.get(i) {
            if x.is_ascii_digit() {
                chiffres.push(x);
                fin = i;
            } else if !matches!(x, ' ' | '-' | '.') {
                break;
            }
            i = i.saturating_add(1);
        }
        if chiffres.len() >= CHIFFRES_PAN_MIN {
            let lettre = |p: Option<&char>| p.is_some_and(|x| x.is_alphabetic());
            let colle = lettre(debut.checked_sub(1).and_then(|k| car.get(k)))
                || lettre(car.get(fin.saturating_add(1)));
            if !colle || luhn(&chiffres) {
                return true;
            }
        }
    }
    false
}

/// Clé de Luhn valide (ISO/IEC 7812-1).
fn luhn(chiffres: &str) -> bool {
    let mut somme = 0u32;
    for (k, c) in chiffres.bytes().rev().enumerate() {
        let mut d = u32::from(c.saturating_sub(b'0'));
        if k % 2 == 1 {
            d = d.saturating_mul(2);
            if d > 9 {
                d = d.saturating_sub(9);
            }
        }
        somme = somme.saturating_add(d);
    }
    somme.is_multiple_of(10)
}

/// Erreurs du canon `PAIEMENT_TENTATIVE`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurPaiement {
    /// Schéma.
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
    /// Règle ou invariant violé.
    #[error("{invariant} : {detail}")]
    Incoherence {
        /// Identifiant d'exigence ou d'invariant.
        invariant: &'static str,
        /// Détail.
        detail: String,
    },
    /// Échec du scellement.
    #[error(transparent)]
    Scellement(#[from] ErreurScellement),
}

fn exiger(
    c: bool,
    invariant: &'static str,
    detail: impl Into<String>,
) -> Result<(), ErreurPaiement> {
    if c {
        Ok(())
    } else {
        Err(ErreurPaiement::Incoherence {
            invariant,
            detail: detail.into(),
        })
    }
}

fn operateur_valide(o: &RefOperateur) -> bool {
    texte_valide(&o.id, 64) && texte_valide(&o.nom_affiche, LONGUEUR_MAX_TEXTE)
}

/// Identifiant imprimé d'une tentative : `<source>-T<num_doc>`.
#[must_use]
pub fn identifiant_tentative(source: &SourceId, num_doc: NumDoc) -> String {
    format!("{source}-T{:08}", num_doc.get())
}

/// Référence cryptographique d'une tentative scellée (numéro `<source>-T<num_doc>`).
#[must_use]
pub fn reference_tentative(enr: &EnregistrementScelle) -> RefDocument {
    RefDocument {
        source_id: enr.en_tete.source_id.clone(),
        seq: enr.en_tete.seq,
        numero: identifiant_tentative(&enr.en_tete.source_id, enr.en_tete.num_doc),
        hash: enr.hash,
    }
}

/// Canon `PAIEMENT_TENTATIVE`, `canon_v = 1` (**provisoire**, D-CERT-03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaiementTentativeCanonV1 {
    /// Mode (formation ⇔ source `F-*`).
    pub mode: Mode,
    /// Établissement recopié (autoportance, LNE 3).
    pub etablissement: Etablissement,
    /// Source émettrice.
    pub poste: SourceId,
    /// Libellé de la source émettrice.
    pub libelle_poste: String,
    /// Opérateur (ou `MCP:<compte>` pour un agent, D-MCP-01).
    pub operateur: RefOperateur,
    /// Instant de l'écriture.
    pub horodatage: Horodatage,
    /// Décalage local en minutes.
    pub tz_min: i16,
    /// Journée commerciale.
    pub date_metier: DateMetier,
    /// Phase.
    pub phase: PhaseTentative,
    /// Sens.
    pub sens: SensPaiement,
    /// Code du moyen de paiement (`CB`…).
    pub moyen: String,
    /// Montant en centimes, strictement positif (le sens donne la direction).
    pub montant: i64,
    /// Terminal.
    pub terminal: TerminalRef,
    /// Identifiant de transaction de la caisse (clé d'idempotence auprès du TPE).
    pub transaction_id: String,
    /// Commande (panier) concernée, le cas échéant.
    pub commande: Option<String>,
    /// Tentative `INITIEE` dont celle-ci est l'issue (obligatoire pour toute issue).
    pub initiale: Option<RefDocument>,
    /// Numéro d'autorisation (obligatoire pour `ACCEPTEE`, interdit pour `INITIEE`).
    pub autorisation: Option<String>,
    /// Code réponse du TPE ou de l'émetteur.
    pub code_reponse: Option<String>,
    /// Données non sensibles de la carte (issues `ACCEPTEE` et `REFUSEE` seulement).
    pub carte: Option<CarteMasquee>,
    /// Motif (obligatoire pour `INCONNUE` et `ABANDONNEE`).
    pub motif: Option<String>,
    /// Version logicielle (CLAUDE.md règle 10).
    pub version_logicielle: VersionLogicielle,
}

impl PaiementTentativeCanonV1 {
    /// Contrôles de forme et règles du cycle de vie (MS § 3.4.4, TECH-PAI-01, D-INT-02).
    pub fn valider(&self) -> Result<(), ErreurPaiement> {
        exiger(
            self.mode == self.poste.mode(),
            "INV-CLO-13",
            format!("mode {} sur la source {}", self.mode.code(), self.poste),
        )?;
        exiger(
            texte_valide(&self.libelle_poste, LONGUEUR_MAX_TEXTE),
            "LNE-3",
            "libellé du poste",
        )?;
        exiger(
            operateur_valide(&self.operateur),
            "MS-3.4.4",
            "opérateur obligatoire",
        )?;
        exiger(
            (-720..=840).contains(&self.tz_min),
            "MS-4.1",
            "tz_min hors de −720..=840",
        )?;
        exiger(code_valide(&self.moyen), "MS-3.4.4", "code du moyen")?;
        exiger(
            self.montant > 0 && self.montant <= MONTANT_MAX_CENTIMES,
            "MS-3.4.4",
            "montant strictement positif et borné (le sens porte la direction)",
        )?;
        exiger(
            texte_valide(&self.terminal.code, 32) && code_valide(&self.terminal.protocole),
            "MS-3.4.4",
            "terminal (code de 1 à 32 caractères, protocole en code)",
        )?;
        exiger(
            texte_valide(&self.transaction_id, 64)
                && self
                    .transaction_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "MS-6.4",
            "identifiant de transaction (1 à 64 caractères [A-Za-z0-9_-])",
        )?;
        let issue = self.phase.est_issue();
        exiger(
            self.initiale.is_some() == issue,
            "MS-6.4",
            "l'initiale est obligatoire pour une issue et interdite pour INITIEE",
        )?;
        exiger(
            self.initiale
                .as_ref()
                .is_none_or(|i| i.source_id.mode() == self.mode),
            "INV-CLO-13",
            "tentative initiale d'un autre mode (CLAUDE.md règle 4)",
        )?;
        let acceptee = self.phase == PhaseTentative::Acceptee;
        exiger(
            !acceptee || self.autorisation.is_some(),
            "D-INT-02",
            "numéro d'autorisation obligatoire pour une tentative acceptée",
        )?;
        exiger(
            issue || (self.autorisation.is_none() && self.code_reponse.is_none()),
            "MS-6.4",
            "aucune réponse du TPE dans une tentative INITIEE",
        )?;
        exiger(
            self.carte.is_none()
                || matches!(
                    self.phase,
                    PhaseTentative::Acceptee | PhaseTentative::Refusee
                ),
            "TECH-PAI-01",
            "données de carte seulement pour une issue acceptée ou refusée",
        )?;
        if let Some(c) = &self.carte {
            c.valider()?;
        }
        exiger(
            !matches!(
                self.phase,
                PhaseTentative::Inconnue | PhaseTentative::Abandonnee
            ) || self.motif.is_some(),
            "MS-6.4",
            "motif obligatoire pour une issue inconnue ou abandonnée",
        )?;
        exiger(
            self.autorisation
                .as_deref()
                .is_none_or(|a| texte_valide(a, 32))
                && self
                    .code_reponse
                    .as_deref()
                    .is_none_or(|c| texte_valide(c, 32))
                && self.commande.as_deref().is_none_or(|c| texte_valide(c, 64))
                && self
                    .motif
                    .as_deref()
                    .is_none_or(|m| texte_valide(m, LONGUEUR_MAX_TEXTE)),
            "MS-4.1",
            "texte trop long ou vide",
        )?;
        // Textes rapportés par le TPE ou saisis (les identifiants produits par la caisse,
        // transaction et commande, ne portent jamais de donnée de carte).
        let textes = [
            self.autorisation.as_deref(),
            self.code_reponse.as_deref(),
            self.motif.as_deref(),
        ];
        exiger(
            !textes.into_iter().flatten().any(contient_numero_carte),
            "TECH-PAI-01",
            "numéro de carte probable dans un texte de la tentative (jamais de PAN complet)",
        )
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("t", TypeEnr::PAIEMENT_TENTATIVE.as_str())
            .ent("v", i64::from(CANON_V))
            .ch("mode", self.mode.code())
            .val("etablissement", self.etablissement.valeur())
            .val(
                "poste",
                Objet::new()
                    .ch("source_id", self.poste.as_str())
                    .ch("libelle", &self.libelle_poste)
                    .fin(),
            )
            .val("operateur", valeur_operateur(&self.operateur))
            .ch("horodatage", &self.horodatage.en_rfc3339())
            .ent("tz_min", i64::from(self.tz_min))
            .ch("date_metier", &self.date_metier.en_texte())
            .ch("phase", self.phase.code())
            .ch("sens", self.sens.code())
            .ch("moyen", &self.moyen)
            .ent("montant", self.montant)
            .val("terminal", self.terminal.valeur())
            .ch("transaction_id", &self.transaction_id)
            .opt_ch("commande", self.commande.as_deref())
            .opt_val("initiale", self.initiale.as_ref().map(RefDocument::valeur))
            .opt_ch("autorisation", self.autorisation.as_deref())
            .opt_ch("code_reponse", self.code_reponse.as_deref())
            .opt_val("carte", self.carte.as_ref().map(CarteMasquee::valeur))
            .opt_ch("motif", self.motif.as_deref())
            .ch("version_logicielle", self.version_logicielle.as_str())
            .fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurPaiement> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon (strict, schéma fermé). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "paiement_tentative")?;
        if c.chaine("t")? != TypeEnr::PAIEMENT_TENTATIVE.as_str() {
            return Err(invalide("t", "PAIEMENT_TENTATIVE attendu"));
        }
        if c.entier("v")? != i64::from(CANON_V) {
            return Err(invalide("v", "version de canon non prise en charge"));
        }
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or_else(|| invalide("mode", mode_texte))?;
        let etablissement = Etablissement::lire(c.objet("etablissement")?)?;
        let mut p = c.objet("poste")?;
        let poste = p.source("source_id")?;
        let libelle_poste = p.chaine("libelle")?;
        p.terminer()?;
        let r = PaiementTentativeCanonV1 {
            mode,
            etablissement,
            poste,
            libelle_poste,
            operateur: lire_operateur(c.objet("operateur")?)?,
            horodatage: c.horodatage("horodatage")?,
            tz_min: c
                .entier("tz_min")
                .and_then(|n| i16::try_from(n).map_err(|_| invalide("tz_min", "hors plage")))?,
            date_metier: c.date("date_metier")?,
            phase: lire_enum(&mut c, "phase", PhaseTentative::depuis_code)?,
            sens: lire_enum(&mut c, "sens", SensPaiement::depuis_code)?,
            moyen: c.chaine("moyen")?,
            montant: c.entier("montant")?,
            terminal: TerminalRef::lire(c.objet("terminal")?)?,
            transaction_id: c.chaine("transaction_id")?,
            commande: c.chaine_opt("commande")?,
            initiale: c
                .objet_opt("initiale")?
                .map(RefDocument::lire)
                .transpose()?,
            autorisation: c.chaine_opt("autorisation")?,
            code_reponse: c.chaine_opt("code_reponse")?,
            carte: c.objet_opt("carte")?.map(CarteMasquee::lire).transpose()?,
            motif: c.chaine_opt("motif")?,
            version_logicielle: VersionLogicielle::nouvelle(&c.chaine("version_logicielle")?)
                .map_err(|e| invalide("version_logicielle", e.to_string()))?,
        };
        c.terminer()?;
        Ok(r)
    }

    /// Relit un enregistrement scellé (type et source émettrice contrôlés).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurPaiement> {
        if enr.en_tete.type_enr != TypeEnr::PAIEMENT_TENTATIVE {
            return Err(invalide("type_enr", "PAIEMENT_TENTATIVE attendu").into());
        }
        let canon = Self::depuis_canon(&enr.canon)?;
        exiger(
            canon.poste == enr.en_tete.source_id,
            "MS-3.2",
            "poste ≠ source de la chaîne",
        )?;
        Ok(canon)
    }

    /// Valide et scelle. Ne modifie pas l'état (ADR 0002).
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurPaiement> {
        let canon = self.canoniser()?;
        exiger(
            self.poste == *etat.source_id(),
            "MS-3.2",
            "canon présenté à la chaîne d'une autre source",
        )?;
        exiger(
            self.initiale
                .as_ref()
                .is_none_or(|i| i.source_id == self.poste),
            "MS-6.4",
            "l'issue est scellée dans la chaîne de la tentative initiale",
        )?;
        Ok(etat.sceller(TypeEnr::PAIEMENT_TENTATIVE, canon, politique, signataires)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_pan_probable() {
        // TECH-PAI-01
        assert!(contient_numero_carte("4970 1012 3456 7890"));
        assert!(contient_numero_carte("X4111111111111111"));
        assert!(!contient_numero_carte("A0000000421010"));
        assert!(contient_numero_carte("carte : 4111-1111-1111-1111."));
        assert!(!contient_numero_carte("AUT 123456"));
        assert!(!contient_numero_carte("E01-P01-T00000003"));
        assert!(!contient_numero_carte("123456789012"));
        assert!(contient_numero_carte("1234567890123"));
    }

    #[test]
    fn carte_masquee_quatre_chiffres_seulement() {
        let mut c = CarteMasquee {
            marque: Some("CB".to_owned()),
            quatre_derniers: Some("7890".to_owned()),
            aid: Some("A0000000421010".to_owned()),
            mode_lecture: Some(ModeLecture::SansContact),
        };
        assert!(c.valider().is_ok());
        c.quatre_derniers = Some("4970101234567890".to_owned());
        assert!(c.valider().is_err());
        c.quatre_derniers = Some("78a0".to_owned());
        assert!(c.valider().is_err());
    }

    #[test]
    fn phases() {
        assert!(!PhaseTentative::Initiee.est_issue());
        assert!(PhaseTentative::TOUS.iter().skip(1).all(|p| p.est_issue()));
    }
}
