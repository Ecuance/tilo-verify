// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Canons des sessions de caisse et des espèces (MS § 3.4.7 ; MET § 2.9 ; CL § 3.4, § 8.2) :
//! \`SESSION_OUVERTURE\` (fond de caisse compté), \`MOUVEMENT_ESPECES\` (apport, prélèvement, dépense,
//! transfert, avec motif), \`COMPTAGE\` (comptage intermédiaire) et \`SESSION_FERMETURE\` (attendu
//! par moyen, compté, écarts, \`comptage_effectue\`), plus le suivi **pur** des espèces d'un
//! intervalle de chaîne ([\`SuiviEspeces\`]) : même code pour le moteur de clôture du poste,
//! l'ingestion et \`tilo-verify\` (INV-CLO-14).
//!
//! Règles appliquées :
//! - CL § 3.1, § 3.4 : les montants d'espèces (fond, mouvements, comptages) ne sont **jamais**
//!   additionnés au CA ni au grand total ; rubrique \`especes\` séparée ;
//! - MET § 2.9 : une seule session ouverte par poste ; un mouvement erroné se corrige par un
//!   mouvement **inverse** qui le référence (\`correction_de\`, montant négatif) ; une session close
//!   n'est jamais corrigée (CLAUDE.md règle 1) ;
//! - CL § 4.2 : le Z ferme d'office la session ouverte (\`motif = Z\`, \`comptage_effectue = false\`) ;
//! - D-INA-06 (défaut 10 €) : motif obligatoire au-delà du seuil d'écart, seuil recopié dans le canon.
//!
//! \`canon_v = 1\` **provisoire** (D-CERT-03), comme les autres canons métier.

use std::collections::{BTreeMap, BTreeSet};

use crate::canon::{self, CANON_V, ValeurCanonique};
use crate::chaine::{EnregistrementScelle, ErreurScellement, EtatChaine};
use crate::domaine::Mode;
use crate::hachage::Empreinte512;
use crate::jet::{RefOperateur, RefSession, VersionLogicielle};
use crate::numerotation::{NatureSource, Seq, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::schema::{
    Champs, ErreurSchema, Objet, code_valide, difference, entier_u64, invalide, somme, texte_valide,
};
use crate::signature::Signataire;
use crate::temps::{DateMetier, Horodatage};
use crate::ticket::{
    Etablissement, LONGUEUR_MAX_TEXTE, RefDocument, TicketCanonV1, enumeration, lire_enum,
    lire_operateur, valeur_operateur,
};

/// Code du moyen de paiement espèces (réservé, MET § 2.8).
pub const MOYEN_ESPECES: &str = "ESPECES";

/// Dénominations EUR admises dans un comptage, en centimes (constante du domaine, MET § 2.9).
pub const DENOMINATIONS_EUR: [u32; 15] = [
    50_000, 20_000, 10_000, 5_000, 2_000, 1_000, 500, 200, 100, 50, 20, 10, 5, 2, 1,
];

/// Seuil d'écart par défaut au-delà duquel un motif est exigé (D-INA-06 : 10 €).
pub const SEUIL_ECART_DEFAUT: i64 = 1_000;

enumeration!(
    /// Nature d'un mouvement d'espèces (MS § 3.4.7).
    NatureMouvement {
        /// Apport (entrée d'espèces hors vente).
        Apport = "APPORT",
        /// Prélèvement (retrait vers le coffre ou la banque).
        Prelevement = "PRELEVEMENT",
        /// Dépense (sortie de caisse justifiée).
        Depense = "DEPENSE",
        /// Transfert entre tiroirs ou sessions.
        Transfert = "TRANSFERT",
    }
);

enumeration!(
    /// Sens d'un transfert d'espèces, vu du tiroir de la session.
    SensTransfert {
        /// Entrée dans le tiroir.
        Entree = "ENTREE",
        /// Sortie du tiroir.
        Sortie = "SORTIE",
    }
);

enumeration!(
    /// Motif de fermeture d'une session (CL § 4.2).
    MotifFermeture {
        /// Fermeture par l'opérateur, avec comptage final.
        Operateur = "OPERATEUR",
        /// Fermeture forcée par le Z (\`comptage_effectue = false\`).
        Z = "Z",
    }
);

/// Erreurs des canons de session et du suivi des espèces.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurSession {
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

pub(crate) fn incoherence(invariant: &'static str, detail: impl Into<String>) -> ErreurSession {
    ErreurSession::Incoherence {
        invariant,
        detail: detail.into(),
    }
}

fn exiger(
    c: bool,
    invariant: &'static str,
    detail: impl Into<String>,
) -> Result<(), ErreurSession> {
    if c {
        Ok(())
    } else {
        Err(incoherence(invariant, detail))
    }
}

fn texte_opt_valide(t: Option<&String>) -> bool {
    t.is_none_or(|t| texte_valide(t, LONGUEUR_MAX_TEXTE))
}

fn operateur_valide(o: &RefOperateur) -> bool {
    texte_valide(&o.id, 64) && texte_valide(&o.nom_affiche, LONGUEUR_MAX_TEXTE)
}

fn valeur_session(s: &RefSession) -> ValeurCanonique {
    Objet::new()
        .ch("source_id", s.source_id.as_str())
        .val("seq", entier_u64(s.seq.get()))
        .fin()
}

fn lire_session(mut c: Champs) -> Result<RefSession, ErreurSchema> {
    let r = RefSession {
        source_id: c.source("source_id")?,
        seq: c.seq("seq")?,
    };
    c.terminer()?;
    Ok(r)
}

fn entete(c: &mut Champs, t: &TypeEnr) -> Result<(), ErreurSchema> {
    if c.chaine("t")? != t.as_str() {
        return Err(invalide("t", format!("{t} attendu")));
    }
    if c.entier("v")? != i64::from(CANON_V) {
        return Err(invalide("v", "version de canon non prise en charge"));
    }
    Ok(())
}

// ---------------------------------------------------------------- comptage

/// Comptage d'un tiroir : espèces par dénomination et montants comptés des autres moyens
/// (chèques, titres…), MET § 2.9 \`ComptageCoupures\`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Comptage {
    /// Espèces : valeur de la dénomination (centimes) → nombre (> 0).
    pub coupures: BTreeMap<u32, u32>,
    /// Montant compté (centimes ≥ 0) par moyen autre que les espèces.
    pub autres: BTreeMap<String, i64>,
}

impl Comptage {
    /// Total des espèces comptées (Σ valeur × nombre), borné.
    pub fn especes(&self) -> Result<i64, ErreurSchema> {
        self.coupures.iter().try_fold(0i64, |acc, (v, n)| {
            let ligne = i64::from(*v)
                .checked_mul(i64::from(*n))
                .ok_or(ErreurSchema::Depassement)?;
            somme(acc, ligne)
        })
    }

    /// Montant compté pour un moyen (espèces comprises).
    pub fn montant(&self, moyen: &str) -> Result<i64, ErreurSchema> {
        if moyen == MOYEN_ESPECES {
            self.especes()
        } else {
            Ok(self.autres.get(moyen).copied().unwrap_or(0))
        }
    }

    /// Contrôles de forme (dénominations EUR, moyens codés, montants positifs).
    pub fn valider(&self) -> Result<(), ErreurSession> {
        for (v, n) in &self.coupures {
            exiger(
                DENOMINATIONS_EUR.contains(v) && *n > 0,
                "MET-2.9",
                format!("dénomination {v} × {n} invalide"),
            )?;
        }
        for (moyen, montant) in &self.autres {
            exiger(
                code_valide(moyen) && moyen != MOYEN_ESPECES && *montant >= 0,
                "MET-2.9",
                format!("montant compté {moyen} invalide"),
            )?;
        }
        self.especes()?;
        Ok(())
    }

    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .val(
                "coupures",
                ValeurCanonique::Tableau(
                    self.coupures
                        .iter()
                        .map(|(v, n)| {
                            Objet::new()
                                .ent("valeur", i64::from(*v))
                                .ent("nombre", i64::from(*n))
                                .fin()
                        })
                        .collect(),
                ),
            )
            .val(
                "autres",
                ValeurCanonique::Tableau(
                    self.autres
                        .iter()
                        .map(|(m, x)| Objet::new().ch("moyen", m).ent("montant", *x).fin())
                        .collect(),
                ),
            )
            .fin()
    }

    fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let mut coupures = BTreeMap::new();
        for v in c.tableau("coupures")? {
            let mut x = Champs::depuis(v, "coupures")?;
            let valeur: u32 = x.naturel("valeur")?;
            let nombre: u32 = x.naturel("nombre")?;
            x.terminer()?;
            if coupures.insert(valeur, nombre).is_some()
                || coupures.keys().next_back() != Some(&valeur)
            {
                return Err(invalide(
                    "coupures",
                    "dénominations non triées ou en double",
                ));
            }
        }
        let mut autres = BTreeMap::new();
        for v in c.tableau("autres")? {
            let mut x = Champs::depuis(v, "autres")?;
            let moyen = x.code("moyen")?;
            let montant = x.entier("montant")?;
            x.terminer()?;
            if autres.insert(moyen.clone(), montant).is_some()
                || autres.keys().next_back() != Some(&moyen)
            {
                return Err(invalide("autres", "moyens non triés ou en double"));
            }
        }
        c.terminer()?;
        Ok(Comptage { coupures, autres })
    }
}

// ---------------------------------------------------------------- rubrique espèces

/// Rubrique espèces d'une session ou d'une clôture (CL § 3.4) : jamais additionnée au CA.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Especes {
    /// Fond de caisse compté à l'ouverture.
    pub fond_ouverture: i64,
    /// Espèces nettes encaissées par les tickets (Σ montant − rendu du moyen \`ESPECES\`).
    pub encaisse_net: i64,
    /// Σ des apports.
    pub apports: i64,
    /// Σ des prélèvements.
    pub prelevements: i64,
    /// Σ des dépenses (sorties de caisse).
    pub depenses: i64,
    /// Σ signé des transferts (entrées − sorties).
    pub transferts: i64,
    /// Attendu = fond + encaissé net + apports − prélèvements − dépenses + transferts.
    pub attendu: i64,
    /// Compté (omis si le comptage n'a pas été effectué).
    pub compte: Option<i64>,
    /// Écart signé = compté − attendu (omis avec le compté).
    pub ecart: Option<i64>,
}

impl Especes {
    /// Attendu recalculé à partir des composantes.
    pub fn attendu_calcule(&self) -> Result<i64, ErreurSchema> {
        let entrees = somme(
            somme(self.fond_ouverture, self.encaisse_net)?,
            somme(self.apports, self.transferts)?,
        )?;
        difference(entrees, somme(self.prelevements, self.depenses)?)
    }

    /// Recalcule l'attendu (et l'écart si un compté est présent).
    pub fn recalculer(mut self) -> Result<Especes, ErreurSchema> {
        self.attendu = self.attendu_calcule()?;
        self.ecart = self
            .compte
            .map(|c| difference(c, self.attendu))
            .transpose()?;
        Ok(self)
    }

    /// Cohérence interne : attendu, et écart = compté − attendu (CL § 3.4).
    #[must_use]
    pub fn est_coherente(&self) -> bool {
        self.attendu_calcule().ok() == Some(self.attendu)
            && self.compte.is_some() == self.ecart.is_some()
            && self
                .compte
                .is_none_or(|c| c.checked_sub(self.attendu) == self.ecart)
    }

    /// Additivité (clôtures M et A, INV-CLO-07) : compté et écart sommés seulement s'ils sont
    /// présents des deux côtés.
    pub fn fusionner(&self, autre: &Especes) -> Result<Especes, ErreurSchema> {
        let opt = |a: Option<i64>, b: Option<i64>| -> Result<Option<i64>, ErreurSchema> {
            match (a, b) {
                (Some(a), Some(b)) => Ok(Some(somme(a, b)?)),
                _ => Ok(None),
            }
        };
        Ok(Especes {
            fond_ouverture: somme(self.fond_ouverture, autre.fond_ouverture)?,
            encaisse_net: somme(self.encaisse_net, autre.encaisse_net)?,
            apports: somme(self.apports, autre.apports)?,
            prelevements: somme(self.prelevements, autre.prelevements)?,
            depenses: somme(self.depenses, autre.depenses)?,
            transferts: somme(self.transferts, autre.transferts)?,
            attendu: somme(self.attendu, autre.attendu)?,
            compte: opt(self.compte, autre.compte)?,
            ecart: opt(self.ecart, autre.ecart)?,
        })
    }

    fn ajouter_mouvement(&mut self, m: &MouvementEspecesCanonV1) -> Result<(), ErreurSchema> {
        match (m.nature, m.sens) {
            (NatureMouvement::Apport, _) => self.apports = somme(self.apports, m.montant)?,
            (NatureMouvement::Prelevement, _) => {
                self.prelevements = somme(self.prelevements, m.montant)?;
            }
            (NatureMouvement::Depense, _) => self.depenses = somme(self.depenses, m.montant)?,
            (NatureMouvement::Transfert, Some(SensTransfert::Sortie)) => {
                self.transferts = difference(self.transferts, m.montant)?;
            }
            (NatureMouvement::Transfert, _) => {
                self.transferts = somme(self.transferts, m.montant)?;
            }
        }
        Ok(())
    }

    pub(crate) fn ecrire(&self, o: &mut Objet) {
        o.ent("fond_ouverture", self.fond_ouverture)
            .ent("encaisse_net", self.encaisse_net)
            .ent("apports", self.apports)
            .ent("prelevements", self.prelevements)
            .ent("depenses", self.depenses)
            .ent("transferts", self.transferts)
            .ent("attendu", self.attendu)
            .opt_ent("compte", self.compte)
            .opt_ent("ecart", self.ecart);
    }

    pub(crate) fn lire(c: &mut Champs) -> Result<Especes, ErreurSchema> {
        Ok(Especes {
            fond_ouverture: c.entier("fond_ouverture")?,
            encaisse_net: c.entier("encaisse_net")?,
            apports: c.entier("apports")?,
            prelevements: c.entier("prelevements")?,
            depenses: c.entier("depenses")?,
            transferts: c.entier("transferts")?,
            attendu: c.entier("attendu")?,
            compte: c.entier_opt("compte")?,
            ecart: c.entier_opt("ecart")?,
        })
    }
}

/// Attendu, compté et écart d'un moyen autre que les espèces, à la fermeture d'une session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LigneMoyen {
    /// Moyen de paiement.
    pub moyen: String,
    /// Attendu (Σ nets des tickets de la session).
    pub attendu: i64,
    /// Compté (si comptage effectué).
    pub compte: Option<i64>,
    /// Écart = compté − attendu.
    pub ecart: Option<i64>,
}

// ---------------------------------------------------------------- contexte commun

/// Contexte commun des canons de session (identité, horodatage, version).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContexteSession {
    /// Mode (formation ⇔ source \`F-*\`, CLAUDE.md règle 4).
    pub mode: Mode,
    /// Établissement recopié.
    pub etablissement: Etablissement,
    /// Poste (source de la chaîne).
    pub poste: SourceId,
    /// Libellé du poste.
    pub libelle_poste: String,
    /// Opérateur (absent seulement pour une fermeture forcée par un Z automatique).
    pub operateur: Option<RefOperateur>,
    /// Instant d'émission.
    pub horodatage: Horodatage,
    /// Décalage local en minutes.
    pub tz_min: i16,
    /// Journée commerciale.
    pub date_metier: DateMetier,
    /// Version logicielle (CLAUDE.md règle 10).
    pub version_logicielle: VersionLogicielle,
}

impl ContexteSession {
    fn valider(&self, operateur_requis: bool) -> Result<(), ErreurSession> {
        exiger(
            self.mode == self.poste.mode(),
            "INV-CLO-13",
            format!("mode {} sur la source {}", self.mode.code(), self.poste),
        )?;
        exiger(
            matches!(
                self.poste.nature(),
                NatureSource::Poste | NatureSource::Formation
            ),
            "MS-3.2",
            "une session de caisse appartient à un poste physique",
        )?;
        let e = &self.etablissement;
        exiger(
            e.siret.len() == 14
                && e.siret.bytes().all(|b| b.is_ascii_digit())
                && e.siret.starts_with(e.siren.as_str())
                && texte_valide(&e.nom, LONGUEUR_MAX_TEXTE)
                && texte_valide(&e.adresse, LONGUEUR_MAX_TEXTE),
            "LNE-3",
            "identité de l'établissement",
        )?;
        exiger(
            texte_valide(&self.libelle_poste, LONGUEUR_MAX_TEXTE),
            "LNE-3",
            "libellé du poste",
        )?;
        exiger(
            (-720..=840).contains(&self.tz_min),
            "MS-4.1",
            "tz_min hors de −720..=840",
        )?;
        exiger(
            self.operateur.as_ref().is_none_or(operateur_valide),
            "MS-4.1",
            "opérateur",
        )?;
        exiger(
            !operateur_requis || self.operateur.is_some(),
            "MET-2.9",
            "opérateur obligatoire",
        )
    }

    fn ecrire(&self, o: &mut Objet) {
        o.ch("mode", self.mode.code())
            .val("etablissement", self.etablissement.valeur())
            .val(
                "poste",
                Objet::new()
                    .ch("source_id", self.poste.as_str())
                    .ch("libelle", &self.libelle_poste)
                    .fin(),
            )
            .opt_val("operateur", self.operateur.as_ref().map(valeur_operateur))
            .ch("horodatage", &self.horodatage.en_rfc3339())
            .ent("tz_min", i64::from(self.tz_min))
            .ch("date_metier", &self.date_metier.en_texte())
            .ch("version_logicielle", self.version_logicielle.as_str());
    }

    fn lire(c: &mut Champs) -> Result<Self, ErreurSchema> {
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or_else(|| invalide("mode", mode_texte))?;
        let etablissement = Etablissement::lire(c.objet("etablissement")?)?;
        let mut p = c.objet("poste")?;
        let poste = p.source("source_id")?;
        let libelle_poste = p.chaine("libelle")?;
        p.terminer()?;
        let operateur = c.objet_opt("operateur")?.map(lire_operateur).transpose()?;
        let horodatage = c.horodatage("horodatage")?;
        let tz_min = c
            .entier("tz_min")
            .and_then(|n| i16::try_from(n).map_err(|_| invalide("tz_min", "hors plage")))?;
        let date_metier = c.date("date_metier")?;
        let version_logicielle = VersionLogicielle::nouvelle(&c.chaine("version_logicielle")?)
            .map_err(|e| invalide("version_logicielle", e.to_string()))?;
        Ok(ContexteSession {
            mode,
            etablissement,
            poste,
            libelle_poste,
            operateur,
            horodatage,
            tz_min,
            date_metier,
            version_logicielle,
        })
    }
}

fn session_du_poste(s: &RefSession, ctx: &ContexteSession) -> Result<(), ErreurSession> {
    exiger(
        s.source_id == ctx.poste,
        "MET-2.9",
        "session d'un autre poste",
    )
}

fn relire<T>(
    enr: &EnregistrementScelle,
    t: &TypeEnr,
    lire: impl FnOnce(&[u8]) -> Result<T, ErreurSchema>,
    poste: impl FnOnce(&T) -> &SourceId,
) -> Result<T, ErreurSession> {
    if enr.en_tete.type_enr != *t {
        return Err(invalide("type_enr", format!("{t} attendu")).into());
    }
    let canon = lire(&enr.canon)?;
    exiger(
        *poste(&canon) == enr.en_tete.source_id,
        "MS-3.2",
        "poste ≠ source de la chaîne",
    )?;
    Ok(canon)
}

fn sceller_canon(
    etat: &EtatChaine,
    poste: &SourceId,
    t: TypeEnr,
    canon: Vec<u8>,
    politique: &PolitiqueVerification,
    signataires: &[&dyn Signataire],
) -> Result<EnregistrementScelle, ErreurSession> {
    exiger(
        poste == etat.source_id(),
        "MS-3.2",
        "canon présenté à la chaîne d'une autre source",
    )?;
    Ok(etat.sceller(t, canon, politique, signataires)?)
}

// ---------------------------------------------------------------- SESSION_OUVERTURE

/// Canon \`SESSION_OUVERTURE\` : ouverture avec fond de caisse compté par dénomination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionOuvertureCanonV1 {
    /// Contexte (opérateur obligatoire).
    pub contexte: ContexteSession,
    /// Fond de caisse compté (espèces seulement).
    pub fond: Comptage,
    /// Horloge synchronisée (état NTP) à l'ouverture.
    pub ntp_synchronise: bool,
    /// Version du référentiel chargé.
    pub referentiel_hash: Option<Empreinte512>,
}

impl SessionOuvertureCanonV1 {
    /// Contrôles de forme.
    pub fn valider(&self) -> Result<(), ErreurSession> {
        self.contexte.valider(true)?;
        self.fond.valider()?;
        exiger(
            self.fond.autres.is_empty(),
            "MET-2.9",
            "le fond de caisse ne compte que des espèces",
        )
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut o = Objet::new();
        o.ch("t", TypeEnr::SESSION_OUVERTURE.as_str())
            .ent("v", i64::from(CANON_V))
            .val("fond", self.fond.valeur())
            .bool("ntp_synchronise", self.ntp_synchronise)
            .opt_ch(
                "referentiel_hash",
                self.referentiel_hash
                    .as_ref()
                    .map(Empreinte512::en_hex)
                    .as_deref(),
            );
        self.contexte.ecrire(&mut o);
        o.fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurSession> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon (strict). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "session_ouverture")?;
        entete(&mut c, &TypeEnr::SESSION_OUVERTURE)?;
        let contexte = ContexteSession::lire(&mut c)?;
        let r = SessionOuvertureCanonV1 {
            contexte,
            fond: Comptage::lire(c.objet("fond")?)?,
            ntp_synchronise: c.booleen("ntp_synchronise")?,
            referentiel_hash: c.empreinte_opt("referentiel_hash")?,
        };
        c.terminer()?;
        Ok(r)
    }

    /// Relit un enregistrement scellé (type et poste contrôlés).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurSession> {
        relire(enr, &TypeEnr::SESSION_OUVERTURE, Self::depuis_canon, |c| {
            &c.contexte.poste
        })
    }

    /// Valide et scelle. Ne modifie pas l'état (ADR 0002).
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurSession> {
        let canon = self.canoniser()?;
        sceller_canon(
            etat,
            &self.contexte.poste,
            TypeEnr::SESSION_OUVERTURE,
            canon,
            politique,
            signataires,
        )
    }
}

// ---------------------------------------------------------------- MOUVEMENT_ESPECES

/// Canon \`MOUVEMENT_ESPECES\` : apport, prélèvement, dépense (sortie de caisse) ou transfert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MouvementEspecesCanonV1 {
    /// Contexte (opérateur obligatoire).
    pub contexte: ContexteSession,
    /// Session ouverte concernée.
    pub session: RefSession,
    /// Nature.
    pub nature: NatureMouvement,
    /// Sens (transfert seulement).
    pub sens: Option<SensTransfert>,
    /// Montant en centimes : > 0, ou < 0 pour le mouvement inverse d'une correction.
    pub montant: i64,
    /// Motif codé (liste \`MOUVEMENT_ESPECES\` du référentiel).
    pub motif_code: String,
    /// Motif libre (obligatoire pour \`AUTRE\`).
    pub motif: Option<String>,
    /// Justificatif (n° de pièce).
    pub justificatif: Option<String>,
    /// Session cible d'un transfert.
    pub session_cible: Option<RefSession>,
    /// Mouvement erroné que celui-ci corrige (inverse, MET § 2.9).
    pub correction_de: Option<RefDocument>,
    /// Responsable ayant autorisé (seuil \`mouvement_especes_max\`).
    pub responsable: Option<RefOperateur>,
}

impl MouvementEspecesCanonV1 {
    /// Contrôles de forme.
    pub fn valider(&self) -> Result<(), ErreurSession> {
        self.contexte.valider(true)?;
        session_du_poste(&self.session, &self.contexte)?;
        exiger(
            self.sens.is_some() == (self.nature == NatureMouvement::Transfert),
            "MS-3.4.7",
            "sens obligatoire pour un transfert, interdit sinon",
        )?;
        exiger(
            self.session_cible.is_none()
                || (self.nature == NatureMouvement::Transfert
                    && self.session_cible.as_ref() != Some(&self.session)
                    && self
                        .session_cible
                        .as_ref()
                        .is_some_and(|s| s.source_id.mode() == self.contexte.mode)),
            "MET-2.9",
            "session cible réservée à un transfert vers une autre session du même mode",
        )?;
        exiger(
            if self.correction_de.is_some() {
                self.montant < 0
            } else {
                self.montant > 0
            },
            "MET-2.9",
            "montant > 0 (ou < 0 pour l'inverse d'un mouvement erroné)",
        )?;
        exiger(
            self.correction_de
                .as_ref()
                .is_none_or(|r| r.source_id == self.contexte.poste),
            "INV-CLO-13",
            "un mouvement ne corrige qu'un mouvement du même poste",
        )?;
        exiger(
            code_valide(&self.motif_code),
            "MET-2.9",
            "motif_code obligatoire",
        )?;
        exiger(
            self.motif_code != "AUTRE" || self.motif.is_some(),
            "MET-2.9",
            "motif obligatoire pour AUTRE",
        )?;
        exiger(
            texte_opt_valide(self.motif.as_ref()) && texte_opt_valide(self.justificatif.as_ref()),
            "MS-4.1",
            "motif ou justificatif trop long",
        )?;
        exiger(
            self.responsable.as_ref().is_none_or(|r| {
                operateur_valide(r)
                    && self.contexte.operateur.as_ref().map(|o| &o.id) != Some(&r.id)
            }),
            "MET-2.6",
            "responsable distinct de l'opérateur",
        )
    }

    /// Effet signé sur le tiroir (+ entrée, − sortie).
    pub fn effet_tiroir(&self) -> Result<i64, ErreurSchema> {
        match (self.nature, self.sens) {
            (NatureMouvement::Apport, _)
            | (NatureMouvement::Transfert, Some(SensTransfert::Entree)) => Ok(self.montant),
            _ => difference(0, self.montant),
        }
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut o = Objet::new();
        o.ch("t", TypeEnr::MOUVEMENT_ESPECES.as_str())
            .ent("v", i64::from(CANON_V))
            .val("session", valeur_session(&self.session))
            .ch("nature", self.nature.code())
            .opt_ch("sens", self.sens.map(SensTransfert::code))
            .ent("montant", self.montant)
            .ch("motif_code", &self.motif_code)
            .opt_ch("motif", self.motif.as_deref())
            .opt_ch("justificatif", self.justificatif.as_deref())
            .opt_val(
                "session_cible",
                self.session_cible.as_ref().map(valeur_session),
            )
            .opt_val(
                "correction_de",
                self.correction_de.as_ref().map(RefDocument::valeur),
            )
            .opt_val(
                "responsable",
                self.responsable.as_ref().map(valeur_operateur),
            );
        self.contexte.ecrire(&mut o);
        o.fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurSession> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon (strict). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "mouvement_especes")?;
        entete(&mut c, &TypeEnr::MOUVEMENT_ESPECES)?;
        let contexte = ContexteSession::lire(&mut c)?;
        let session = lire_session(c.objet("session")?)?;
        let nature = lire_enum(&mut c, "nature", NatureMouvement::depuis_code)?;
        let sens = match c.chaine_opt("sens")? {
            None => None,
            Some(s) => Some(SensTransfert::depuis_code(&s).ok_or_else(|| invalide("sens", s))?),
        };
        let r = MouvementEspecesCanonV1 {
            contexte,
            session,
            nature,
            sens,
            montant: c.entier("montant")?,
            motif_code: c.chaine("motif_code")?,
            motif: c.chaine_opt("motif")?,
            justificatif: c.chaine_opt("justificatif")?,
            session_cible: c
                .objet_opt("session_cible")?
                .map(lire_session)
                .transpose()?,
            correction_de: c
                .objet_opt("correction_de")?
                .map(RefDocument::lire)
                .transpose()?,
            responsable: c
                .objet_opt("responsable")?
                .map(lire_operateur)
                .transpose()?,
        };
        c.terminer()?;
        Ok(r)
    }

    /// Relit un enregistrement scellé (type et poste contrôlés).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurSession> {
        relire(enr, &TypeEnr::MOUVEMENT_ESPECES, Self::depuis_canon, |c| {
            &c.contexte.poste
        })
    }

    /// Valide et scelle. Ne modifie pas l'état (ADR 0002).
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurSession> {
        let canon = self.canoniser()?;
        sceller_canon(
            etat,
            &self.contexte.poste,
            TypeEnr::MOUVEMENT_ESPECES,
            canon,
            politique,
            signataires,
        )
    }
}

// ---------------------------------------------------------------- COMPTAGE

/// Canon \`COMPTAGE\` : comptage intermédiaire d'une session ouverte (sans effet sur les totaux).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComptageCanonV1 {
    /// Contexte (opérateur obligatoire).
    pub contexte: ContexteSession,
    /// Session ouverte concernée.
    pub session: RefSession,
    /// Comptage.
    pub comptage: Comptage,
}

impl ComptageCanonV1 {
    /// Contrôles de forme.
    pub fn valider(&self) -> Result<(), ErreurSession> {
        self.contexte.valider(true)?;
        session_du_poste(&self.session, &self.contexte)?;
        self.comptage.valider()
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut o = Objet::new();
        o.ch("t", TypeEnr::COMPTAGE.as_str())
            .ent("v", i64::from(CANON_V))
            .val("session", valeur_session(&self.session))
            .val("comptage", self.comptage.valeur());
        self.contexte.ecrire(&mut o);
        o.fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurSession> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon (strict). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "comptage")?;
        entete(&mut c, &TypeEnr::COMPTAGE)?;
        let contexte = ContexteSession::lire(&mut c)?;
        let r = ComptageCanonV1 {
            contexte,
            session: lire_session(c.objet("session")?)?,
            comptage: Comptage::lire(c.objet("comptage")?)?,
        };
        c.terminer()?;
        Ok(r)
    }

    /// Relit un enregistrement scellé (type et poste contrôlés).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurSession> {
        relire(enr, &TypeEnr::COMPTAGE, Self::depuis_canon, |c| {
            &c.contexte.poste
        })
    }

    /// Valide et scelle. Ne modifie pas l'état (ADR 0002).
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurSession> {
        let canon = self.canoniser()?;
        sceller_canon(
            etat,
            &self.contexte.poste,
            TypeEnr::COMPTAGE,
            canon,
            politique,
            signataires,
        )
    }
}

// ---------------------------------------------------------------- SESSION_FERMETURE

/// Canon \`SESSION_FERMETURE\` : attendu (moteur unique) vs compté par moyen, écarts, motif.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionFermetureCanonV1 {
    /// Contexte (opérateur obligatoire si \`motif = OPERATEUR\`).
    pub contexte: ContexteSession,
    /// Référence à l'ouverture.
    pub session: RefSession,
    /// Motif de fermeture.
    pub motif: MotifFermeture,
    /// Comptage final (\`comptage_effectue\` ⇔ présent).
    pub comptage: Option<Comptage>,
    /// Rubrique espèces de la session.
    pub especes: Especes,
    /// Autres moyens rencontrés ou comptés, triés par code.
    pub autres_moyens: Vec<LigneMoyen>,
    /// Seuil d'écart recopié (D-INA-06).
    pub seuil_ecart: i64,
    /// Motif de l'écart (obligatoire au-delà du seuil).
    pub motif_ecart: Option<String>,
    /// Nombre de tickets rattachés à la session.
    pub nb_tickets: i64,
}

impl SessionFermetureCanonV1 {
    /// \`comptage_effectue\` (faux si fermeture forcée par le Z).
    #[must_use]
    pub fn comptage_effectue(&self) -> bool {
        self.comptage.is_some()
    }

    /// Prépare la fermeture d'une session en cours (attendus du moteur unique, écarts).
    pub fn preparer(
        contexte: ContexteSession,
        en_cours: &SessionEnCours,
        motif: MotifFermeture,
        comptage: Option<Comptage>,
        seuil_ecart: i64,
        motif_ecart: Option<String>,
    ) -> Result<Self, ErreurSession> {
        let (especes, autres_moyens) = en_cours.attendus(comptage.as_ref())?;
        let f = SessionFermetureCanonV1 {
            contexte,
            session: en_cours.reference.clone(),
            motif,
            comptage,
            especes,
            autres_moyens,
            seuil_ecart,
            motif_ecart,
            nb_tickets: en_cours.nb_tickets,
        };
        f.valider()?;
        Ok(f)
    }

    /// Contrôles de forme (cohérence attendu / compté / écart, motif au-delà du seuil).
    pub fn valider(&self) -> Result<(), ErreurSession> {
        self.contexte
            .valider(self.motif == MotifFermeture::Operateur)?;
        session_du_poste(&self.session, &self.contexte)?;
        exiger(
            self.motif == MotifFermeture::Operateur || self.comptage.is_none(),
            "CL-4.2",
            "fermeture forcée par le Z : comptage_effectue = false",
        )?;
        exiger(
            self.motif == MotifFermeture::Z || self.comptage.is_some(),
            "MET-2.9",
            "fermeture par l'opérateur : comptage final obligatoire",
        )?;
        if let Some(c) = &self.comptage {
            c.valider()?;
        }
        let e = &self.especes;
        exiger(e.est_coherente(), "CL-3.4", "rubrique espèces incohérente")?;
        exiger(
            e.compte.is_some() == self.comptage.is_some()
                && self
                    .comptage
                    .as_ref()
                    .is_none_or(|c| c.especes().ok() == e.compte),
            "CL-3.4",
            "espèces comptées ≠ comptage",
        )?;
        let mut precedent: Option<&str> = None;
        for l in &self.autres_moyens {
            exiger(
                code_valide(&l.moyen)
                    && l.moyen != MOYEN_ESPECES
                    && precedent.is_none_or(|p| p < l.moyen.as_str()),
                "CL-3.4",
                "autres moyens non triés, en double ou espèces",
            )?;
            precedent = Some(&l.moyen);
            exiger(
                l.compte.is_some() == self.comptage.is_some()
                    && self
                        .comptage
                        .as_ref()
                        .is_none_or(|c| c.montant(&l.moyen).ok() == l.compte)
                    && l.compte.is_some() == l.ecart.is_some()
                    && l.compte.is_none_or(|c| c.checked_sub(l.attendu) == l.ecart),
                "CL-3.4",
                format!("moyen {} : compté ou écart incohérent", l.moyen),
            )?;
        }
        if let Some(c) = &self.comptage {
            exiger(
                c.autres
                    .keys()
                    .all(|m| self.autres_moyens.iter().any(|l| &l.moyen == m)),
                "CL-3.4",
                "moyen compté absent des écarts",
            )?;
        }
        exiger(self.seuil_ecart >= 0, "D-INA-06", "seuil négatif")?;
        let depasse = e
            .ecart
            .into_iter()
            .chain(self.autres_moyens.iter().filter_map(|l| l.ecart))
            .any(|x| x.checked_abs().is_none_or(|a| a > self.seuil_ecart));
        exiger(
            !depasse || self.motif_ecart.is_some(),
            "D-INA-06",
            "motif obligatoire pour un écart au-delà du seuil",
        )?;
        exiger(
            texte_opt_valide(self.motif_ecart.as_ref()),
            "MS-4.1",
            "motif d'écart trop long",
        )?;
        exiger(self.nb_tickets >= 0, "MS-3.4.7", "nb_tickets négatif")
    }

    /// Valeur canonique.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut es = Objet::new();
        self.especes.ecrire(&mut es);
        let mut o = Objet::new();
        o.ch("t", TypeEnr::SESSION_FERMETURE.as_str())
            .ent("v", i64::from(CANON_V))
            .val("session", valeur_session(&self.session))
            .ch("motif", self.motif.code())
            .bool("comptage_effectue", self.comptage_effectue())
            .opt_val("comptage", self.comptage.as_ref().map(Comptage::valeur))
            .val("especes", es.fin())
            .val(
                "autres_moyens",
                ValeurCanonique::Tableau(
                    self.autres_moyens
                        .iter()
                        .map(|l| {
                            Objet::new()
                                .ch("moyen", &l.moyen)
                                .ent("attendu", l.attendu)
                                .opt_ent("compte", l.compte)
                                .opt_ent("ecart", l.ecart)
                                .fin()
                        })
                        .collect(),
                ),
            )
            .ent("seuil_ecart", self.seuil_ecart)
            .opt_ch("motif_ecart", self.motif_ecart.as_deref())
            .ent("nb_tickets", self.nb_tickets);
        self.contexte.ecrire(&mut o);
        o.fin()
    }

    /// Octets canoniques (valide d'abord).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurSession> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon (strict). Ne valide pas.
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "session_fermeture")?;
        entete(&mut c, &TypeEnr::SESSION_FERMETURE)?;
        let contexte = ContexteSession::lire(&mut c)?;
        let session = lire_session(c.objet("session")?)?;
        let motif = lire_enum(&mut c, "motif", MotifFermeture::depuis_code)?;
        let comptage_effectue = c.booleen("comptage_effectue")?;
        let comptage = c.objet_opt("comptage")?.map(Comptage::lire).transpose()?;
        if comptage_effectue != comptage.is_some() {
            return Err(invalide("comptage_effectue", "incohérent avec comptage"));
        }
        let mut es = c.objet("especes")?;
        let especes = Especes::lire(&mut es)?;
        es.terminer()?;
        let autres_moyens = c
            .tableau("autres_moyens")?
            .into_iter()
            .map(|v| {
                let mut l = Champs::depuis(v, "autres_moyens")?;
                let r = LigneMoyen {
                    moyen: l.code("moyen")?,
                    attendu: l.entier("attendu")?,
                    compte: l.entier_opt("compte")?,
                    ecart: l.entier_opt("ecart")?,
                };
                l.terminer()?;
                Ok(r)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let r = SessionFermetureCanonV1 {
            contexte,
            session,
            motif,
            comptage,
            especes,
            autres_moyens,
            seuil_ecart: c.entier("seuil_ecart")?,
            motif_ecart: c.chaine_opt("motif_ecart")?,
            nb_tickets: c.entier("nb_tickets")?,
        };
        c.terminer()?;
        Ok(r)
    }

    /// Relit un enregistrement scellé (type et poste contrôlés).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurSession> {
        relire(enr, &TypeEnr::SESSION_FERMETURE, Self::depuis_canon, |c| {
            &c.contexte.poste
        })
    }

    /// Valide et scelle. Ne modifie pas l'état (ADR 0002).
    pub fn sceller(
        &self,
        etat: &EtatChaine,
        politique: &PolitiqueVerification,
        signataires: &[&dyn Signataire],
    ) -> Result<EnregistrementScelle, ErreurSession> {
        let canon = self.canoniser()?;
        sceller_canon(
            etat,
            &self.contexte.poste,
            TypeEnr::SESSION_FERMETURE,
            canon,
            politique,
            signataires,
        )
    }
}

// ---------------------------------------------------------------- suivi des espèces

/// Session de caisse résumée dans un Z (\`sessions[]\`, CL § 8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCloture {
    /// Position de l'ouverture.
    pub ouverture_seq: Seq,
    /// Position de la fermeture.
    pub fermeture_seq: Seq,
    /// Fermeture forcée par le Z.
    pub forcee: bool,
    /// Opérateur de l'ouverture.
    pub operateur_id: String,
}

impl SessionCloture {
    pub(crate) fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .val("ouverture_seq", entier_u64(self.ouverture_seq.get()))
            .val("fermeture_seq", entier_u64(self.fermeture_seq.get()))
            .bool("forcee", self.forcee)
            .ch("operateur_id", &self.operateur_id)
            .fin()
    }

    pub(crate) fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let r = SessionCloture {
            ouverture_seq: c.seq("ouverture_seq")?,
            fermeture_seq: c.seq("fermeture_seq")?,
            forcee: c.booleen("forcee")?,
            operateur_id: c.chaine("operateur_id")?,
        };
        c.terminer()?;
        Ok(r)
    }
}

/// Rubrique espèces d'une clôture, avec ses compteurs hors ticket (CL § 8.2 \`especes\`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EspecesCloture {
    /// Rubrique espèces.
    pub especes: Especes,
    /// Nombre de sessions fermées dans la période.
    pub nb_sessions: i64,
    /// Dont fermées d'office par le Z.
    pub nb_sessions_forcees: i64,
    /// Nombre de mouvements d'espèces (corrections comprises).
    pub nb_mouvements: i64,
}

impl EspecesCloture {
    /// Additivité (M, A ; INV-CLO-07).
    pub fn fusionner(&self, autre: &EspecesCloture) -> Result<EspecesCloture, ErreurSchema> {
        Ok(EspecesCloture {
            especes: self.especes.fusionner(&autre.especes)?,
            nb_sessions: somme(self.nb_sessions, autre.nb_sessions)?,
            nb_sessions_forcees: somme(self.nb_sessions_forcees, autre.nb_sessions_forcees)?,
            nb_mouvements: somme(self.nb_mouvements, autre.nb_mouvements)?,
        })
    }

    /// Fusion d'une suite de rubriques facultatives : \`None\` si aucune n'est présente.
    pub fn fusionner_toutes<'a>(
        rubriques: impl IntoIterator<Item = Option<&'a EspecesCloture>>,
    ) -> Result<Option<EspecesCloture>, ErreurSchema> {
        let mut r: Option<EspecesCloture> = None;
        for e in rubriques.into_iter().flatten() {
            r = Some(match r {
                None => *e,
                Some(acc) => acc.fusionner(e)?,
            });
        }
        Ok(r)
    }

    /// Cohérence interne.
    #[must_use]
    pub fn est_coherente(&self) -> bool {
        self.especes.est_coherente()
            && self.nb_sessions >= 0
            && (0..=self.nb_sessions).contains(&self.nb_sessions_forcees)
            && self.nb_mouvements >= 0
    }

    pub(crate) fn valeur(&self) -> ValeurCanonique {
        let mut o = Objet::new();
        self.especes.ecrire(&mut o);
        o.ent("nb_sessions", self.nb_sessions)
            .ent("nb_sessions_forcees", self.nb_sessions_forcees)
            .ent("nb_mouvements", self.nb_mouvements);
        o.fin()
    }

    pub(crate) fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let especes = Especes::lire(&mut c)?;
        let r = EspecesCloture {
            especes,
            nb_sessions: c.entier("nb_sessions")?,
            nb_sessions_forcees: c.entier("nb_sessions_forcees")?,
            nb_mouvements: c.entier("nb_mouvements")?,
        };
        c.terminer()?;
        Ok(r)
    }
}

/// Session ouverte, telle que reconstruite à partir de la chaîne.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionEnCours {
    /// Référence de l'ouverture.
    pub reference: RefSession,
    /// Hash de l'ouverture.
    pub hash: Empreinte512,
    /// Opérateur de l'ouverture.
    pub operateur_id: String,
    /// Espèces de la session (sans compté).
    pub especes: Especes,
    /// Nets des autres moyens de paiement des tickets de la session.
    pub nets: BTreeMap<String, i64>,
    /// Nombre de tickets rattachés.
    pub nb_tickets: i64,
    /// Mouvements de la session, par (seq, hash) : nature et montant restant corrigible.
    mouvements: BTreeMap<(u64, Empreinte512), (NatureMouvement, i64)>,
}

impl SessionEnCours {
    /// Attendus de fermeture (moteur unique, CL § 3.4), avec compté et écarts si \`comptage\`.
    pub fn attendus(
        &self,
        comptage: Option<&Comptage>,
    ) -> Result<(Especes, Vec<LigneMoyen>), ErreurSchema> {
        let mut especes = self.especes;
        especes.compte = comptage.map(Comptage::especes).transpose()?;
        let especes = especes.recalculer()?;
        let mut moyens: BTreeSet<&String> = self.nets.keys().collect();
        if let Some(c) = comptage {
            moyens.extend(c.autres.keys());
        }
        let mut lignes = Vec::new();
        for moyen in moyens {
            let attendu = self.nets.get(moyen).copied().unwrap_or(0);
            let compte = comptage.map(|c| c.montant(moyen)).transpose()?;
            let ecart = compte.map(|c| difference(c, attendu)).transpose()?;
            lignes.push(LigneMoyen {
                moyen: moyen.clone(),
                attendu,
                compte,
                ecart,
            });
        }
        Ok((especes, lignes))
    }
}

/// Suivi pur des sessions et des espèces d'un intervalle de chaîne (entre deux Z) : alimenté
/// dans l'ordre des \`seq\`, il recalcule les attendus et contrôle INV-CLO-14 (une seule session
/// ouverte, mouvements et tickets rattachés à la session ouverte, attendus stockés = recalculés,
/// toute session ouverte est fermée avant le Z).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuiviEspeces {
    ouverte: Option<SessionEnCours>,
    sessions: Vec<SessionCloture>,
    total: Especes,
    comptes: Option<i64>,
    nb_fermetures: i64,
    nb_forcees: i64,
    nb_mouvements: i64,
    actif: bool,
}

fn invariant14(detail: impl Into<String>) -> ErreurSession {
    incoherence("INV-CLO-14", detail)
}

impl SuiviEspeces {
    /// Suivi vide (début d'intervalle).
    #[must_use]
    pub fn nouveau() -> Self {
        Self::default()
    }

    /// Session ouverte, s'il y en a une.
    #[must_use]
    pub fn session_ouverte(&self) -> Option<&SessionEnCours> {
        self.ouverte.as_ref()
    }

    /// Contrôle le rattachement d'un ticket : sa session, si elle est citée, est la session ouverte.
    pub fn controler_ticket(&self, t: &TicketCanonV1) -> Result<(), ErreurSession> {
        match (&t.session, &self.ouverte) {
            (None, _) => Ok(()),
            (Some(s), Some(o)) if *s == o.reference => Ok(()),
            (Some(s), _) => Err(invariant14(format!(
                "ticket rattaché à la session {} seq {} qui n'est pas ouverte",
                s.source_id, s.seq
            ))),
        }
    }

    fn session_ouverte_mut(
        &mut self,
        s: &RefSession,
        quoi: &str,
    ) -> Result<&mut SessionEnCours, ErreurSession> {
        match &mut self.ouverte {
            Some(o) if o.reference == *s => Ok(o),
            _ => Err(invariant14(format!(
                "{quoi} rattaché à une session non ouverte (seq {})",
                s.seq
            ))),
        }
    }

    /// Prend en compte un enregistrement de l'intervalle (les autres types sont ignorés).
    pub fn observer(&mut self, enr: &EnregistrementScelle) -> Result<(), ErreurSession> {
        let t = &enr.en_tete.type_enr;
        if *t == TypeEnr::TICKET {
            let ticket = TicketCanonV1::depuis_enregistrement(enr)
                .map_err(|e| invariant14(format!("ticket seq {} : {e}", enr.en_tete.seq)))?;
            self.controler_ticket(&ticket)?;
            for r in &ticket.reglements {
                let net = difference(r.montant, r.rendu)?;
                if r.moyen == MOYEN_ESPECES {
                    self.total.encaisse_net = somme(self.total.encaisse_net, net)?;
                }
                if let Some(o) = self.ouverte.as_mut().filter(|_| ticket.session.is_some()) {
                    if r.moyen == MOYEN_ESPECES {
                        o.especes.encaisse_net = somme(o.especes.encaisse_net, net)?;
                    } else {
                        let e = o.nets.entry(r.moyen.clone()).or_insert(0);
                        *e = somme(*e, net)?;
                    }
                }
            }
            if let Some(o) = self.ouverte.as_mut().filter(|_| ticket.session.is_some()) {
                o.nb_tickets = somme(o.nb_tickets, 1)?;
            }
        } else if *t == TypeEnr::SESSION_OUVERTURE {
            let s = SessionOuvertureCanonV1::depuis_enregistrement(enr)?;
            s.valider()?;
            if self.ouverte.is_some() {
                return Err(invariant14("une seule session ouverte par poste"));
            }
            let fond = s.fond.especes()?;
            self.total.fond_ouverture = somme(self.total.fond_ouverture, fond)?;
            self.ouverte = Some(SessionEnCours {
                reference: RefSession {
                    source_id: enr.en_tete.source_id.clone(),
                    seq: enr.en_tete.seq,
                },
                hash: enr.hash,
                operateur_id: s
                    .contexte
                    .operateur
                    .as_ref()
                    .map(|o| o.id.clone())
                    .unwrap_or_default(),
                especes: Especes {
                    fond_ouverture: fond,
                    ..Especes::default()
                }
                .recalculer()?,
                nets: BTreeMap::new(),
                nb_tickets: 0,
                mouvements: BTreeMap::new(),
            });
            self.actif = true;
        } else if *t == TypeEnr::MOUVEMENT_ESPECES {
            let m = MouvementEspecesCanonV1::depuis_enregistrement(enr)?;
            m.valider()?;
            let o = self.session_ouverte_mut(&m.session, "mouvement d'espèces")?;
            if let Some(r) = &m.correction_de {
                // Inverse d'un mouvement erroné : même nature (et sens), jamais au-delà de
                // l'original (MET § 2.9).
                let cle = (r.seq.get(), r.hash);
                let restant = match o.mouvements.get_mut(&cle) {
                    Some((nature, restant)) if *nature == m.nature => restant,
                    _ => {
                        return Err(invariant14(
                            "correction d'un mouvement inconnu de la session ou d'une autre nature",
                        ));
                    }
                };
                let apres = somme(*restant, m.montant)?;
                if apres < 0 {
                    return Err(invariant14(
                        "correction d'un mouvement au-delà de son montant",
                    ));
                }
                *restant = apres;
            } else {
                o.mouvements
                    .insert((enr.en_tete.seq.get(), enr.hash), (m.nature, m.montant));
            }
            o.especes.ajouter_mouvement(&m)?;
            o.especes = o.especes.recalculer()?;
            self.total.ajouter_mouvement(&m)?;
            self.nb_mouvements = somme(self.nb_mouvements, 1)?;
            self.actif = true;
        } else if *t == TypeEnr::COMPTAGE {
            let c = ComptageCanonV1::depuis_enregistrement(enr)?;
            c.valider()?;
            self.session_ouverte_mut(&c.session, "comptage")?;
        } else if *t == TypeEnr::SESSION_FERMETURE {
            let f = SessionFermetureCanonV1::depuis_enregistrement(enr)?;
            f.valider()?;
            let o = self.session_ouverte_mut(&f.session, "fermeture")?;
            let (ouverture_seq, operateur_id) = (o.reference.seq, o.operateur_id.clone());
            let (especes, autres) = o.attendus(f.comptage.as_ref())?;
            if especes != f.especes {
                return Err(invariant14(format!(
                    "fermeture seq {} : espèces attendues stockées ≠ recalculées",
                    enr.en_tete.seq
                )));
            }
            if autres != f.autres_moyens || o.nb_tickets != f.nb_tickets {
                return Err(invariant14(format!(
                    "fermeture seq {} : attendus des autres moyens stockés ≠ recalculés",
                    enr.en_tete.seq
                )));
            }
            let forcee = f.motif == MotifFermeture::Z;
            self.sessions.push(SessionCloture {
                ouverture_seq,
                fermeture_seq: enr.en_tete.seq,
                forcee,
                operateur_id,
            });
            self.comptes = match (self.nb_fermetures, self.comptes, especes.compte) {
                (0, _, c) => c,
                (_, Some(a), Some(b)) => Some(somme(a, b)?),
                _ => None,
            };
            self.nb_fermetures = somme(self.nb_fermetures, 1)?;
            if forcee {
                self.nb_forcees = somme(self.nb_forcees, 1)?;
            }
            self.ouverte = None;
        }
        Ok(())
    }

    /// Rubrique \`especes\` et liste \`sessions\` du Z de l'intervalle ; \`None\` si l'intervalle ne
    /// contient ni session ni mouvement d'espèces (rétrocompatibilité des Z sans session).
    /// Refuse un intervalle qui se termine sur une session ouverte (INV-CLO-14 : le Z la ferme
    /// d'office **avant** lui).
    pub fn terminer(
        &self,
    ) -> Result<(Option<EspecesCloture>, Option<Vec<SessionCloture>>), ErreurSession> {
        if self.ouverte.is_some() {
            return Err(invariant14("session ouverte non fermée avant le Z"));
        }
        if !self.actif {
            return Ok((None, None));
        }
        let mut especes = self.total;
        especes.compte = self.comptes.filter(|_| self.nb_fermetures > 0);
        let especes = especes.recalculer()?;
        Ok((
            Some(EspecesCloture {
                especes,
                nb_sessions: self.nb_fermetures,
                nb_sessions_forcees: self.nb_forcees,
                nb_mouvements: self.nb_mouvements,
            }),
            Some(self.sessions.clone()),
        ))
    }
}
