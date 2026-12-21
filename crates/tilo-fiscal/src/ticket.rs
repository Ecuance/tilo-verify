// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Canon `TICKET` (`TicketCanonV1`, MS § 3.4.1 ; IN § 4.2-4.4 ; catalogue § 7.7).
//!
//! Types **simples** (montants en centimes `i64`, quantités en millièmes, taux en points de base,
//! énumérations recopiées sous forme de codes) : `tilo-fiscal` (Apache-2.0 OR MIT, ADR 0003) ne dépend
//! d'aucune crate propriétaire ; la conversion depuis le modèle métier est faite par
//! `tilo-scellement`. Les valeurs sont **recopiées** (libellé, PU, taux et son explication, remises :
//! D-CAT-22 retenue comme hypothèse) : le ticket est autoportant (LNE 3).
//!
//! Règles contrôlées par [`TicketCanonV1::valider`] (auto-vérification avant scellement, ingestion,
//! `tilo-verify`) : signes imposés par nature (CL I-04), cohérence nature / `type_correction` /
//! référence d'origine (INV-INALT-05/06, D-ARB-01 : `CORRECTION_REGLEMENT` présent dès `canon_v = 1`),
//! INV-04 (Σ lignes, Σ TVA, Σ règlements), une entrée de TVA par taux, mode = mode de la source
//! (CLAUDE.md règle 4, INV-CLO-13).
//!
//! Écarts assumés avec MS § 3.4.1 (`canon_v = 1` non figé, D-CERT-03) : un seul `pu` dans la base du
//! ticket (`base_calcul`) au lieu de `pu_ttc` / `pu_ht` ; montants de ligne avant (`total_*`) **et**
//! après (`net_*`) remise de ticket, pour que la ventilation par taux soit recalculable.

use crate::canon::{self, CANON_V, ValeurCanonique};
use crate::chaine::{EnregistrementScelle, ErreurScellement, EtatChaine};
use crate::domaine::Mode;
use crate::hachage::Empreinte512;
use crate::jet::{RefOperateur, RefSession, VersionLogicielle};
use crate::numerotation::{NatureSource, NumDoc, Seq, Siren, SourceId, TypeEnr};
use crate::politique::PolitiqueVerification;
use crate::schema::{
    Champs, ErreurSchema, Objet, code_valide, entier_u64, invalide, somme, texte_valide,
};
use crate::signature::Signataire;
use crate::temps::{DateMetier, Horodatage};

/// Longueur maximale d'un libellé ou d'un texte recopié (MS § 4.1 règle 4).
pub const LONGUEUR_MAX_TEXTE: usize = 200;

/// Devise unique admise (euro).
pub const DEVISE: &str = "EUR";

macro_rules! enumeration {
    ($(#[$doc:meta])* $nom:ident { $($(#[$vdoc:meta])* $var:ident = $code:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $nom {
            $($(#[$vdoc])* $var),+
        }

        impl $nom {
            /// Toutes les valeurs, dans l'ordre canonique.
            pub const TOUS: &'static [$nom] = &[$($nom::$var),+];

            /// Code canonique.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $($nom::$var => $code),+
                }
            }

            /// Lit un code canonique.
            #[must_use]
            pub fn depuis_code(code: &str) -> Option<Self> {
                Self::TOUS.iter().copied().find(|v| v.code() == code)
            }
        }
    };
}
pub(crate) use enumeration;

enumeration!(
    /// Nature du ticket (MS § 3.4.1) : jamais de ticket mixte, signes imposés (CL I-04).
    NatureTicket {
        /// Vente (montants ≥ 0).
        Vente = "VENTE",
        /// Annulation : inverse exact d'un ticket (montants ≤ 0).
        Annulation = "ANNULATION",
        /// Retour : correction partielle (montants ≤ 0).
        Retour = "RETOUR",
    }
);

enumeration!(
    /// Type de correction (IN § 4.2 ; D-ARB-01 : `CORRECTION_REGLEMENT` dès `canon_v = 1`).
    TypeCorrection {
        /// Annulation totale.
        AnnulationTotale = "ANNULATION_TOTALE",
        /// Retour partiel.
        RetourPartiel = "RETOUR_PARTIEL",
        /// Retour dans le cadre d'un échange.
        RetourEchange = "RETOUR_ECHANGE",
        /// Annulation de la voie « annulation + ré-émission » d'une correction de règlement.
        CorrectionReglement = "CORRECTION_REGLEMENT",
        /// Ré-émission (vente) après une annulation.
        Reemission = "REEMISSION",
    }
);

enumeration!(
    /// Forme du justificatif (LEG-TICKET-02).
    FormeTicket {
        /// Ticket de caisse.
        Ticket = "TICKET",
        /// Note (prestation ≥ 25 € TTC).
        Note = "NOTE",
    }
);

enumeration!(
    /// Rôle d'une ligne (D-MET-03 a).
    RoleLigne {
        /// Vente simple.
        Article = "ARTICLE",
        /// En-tête de menu, montants nuls, hors ventilation de TVA.
        Composition = "COMPOSITION",
        /// Composant de menu.
        Composant = "COMPOSANT",
        /// Supplément.
        Option = "OPTION",
    }
);

enumeration!(
    /// Régime de la ligne (D-CLO-04 a : seule `CA` est admise).
    RegimeLigne {
        /// Chiffre d'affaires.
        Ca = "CA",
    }
);

enumeration!(
    /// Base de calcul du ticket (D-MET-05 b).
    BaseCalcul {
        /// Prix toutes taxes comprises.
        Ttc = "TTC",
        /// Prix hors taxes.
        Ht = "HT",
    }
);

/// Montants HT, TVA, TTC (centimes signés).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Montants {
    /// Hors taxes.
    pub ht: i64,
    /// TVA.
    pub tva: i64,
    /// Toutes taxes comprises.
    pub ttc: i64,
}

impl Montants {
    /// Montants nuls.
    pub const ZERO: Montants = Montants {
        ht: 0,
        tva: 0,
        ttc: 0,
    };

    /// `ttc = ht + tva`.
    #[must_use]
    pub fn est_coherent(&self) -> bool {
        self.ht.checked_add(self.tva) == Some(self.ttc)
    }

    /// Somme composante par composante, bornée.
    pub fn plus(&self, autre: &Montants) -> Result<Montants, ErreurSchema> {
        Ok(Montants {
            ht: somme(self.ht, autre.ht)?,
            tva: somme(self.tva, autre.tva)?,
            ttc: somme(self.ttc, autre.ttc)?,
        })
    }

    pub(crate) fn ecrire(&self, o: &mut Objet, prefixe: &str) {
        o.ent(&format!("{prefixe}ht"), self.ht)
            .ent(&format!("{prefixe}tva"), self.tva)
            .ent(&format!("{prefixe}ttc"), self.ttc);
    }

    pub(crate) fn lire(c: &mut Champs, prefixe: &str) -> Result<Montants, ErreurSchema> {
        Ok(Montants {
            ht: c.entier(&format!("{prefixe}ht"))?,
            tva: c.entier(&format!("{prefixe}tva"))?,
            ttc: c.entier(&format!("{prefixe}ttc"))?,
        })
    }

    pub(crate) fn valeur(&self) -> ValeurCanonique {
        let mut o = Objet::new();
        self.ecrire(&mut o, "");
        o.fin()
    }

    pub(crate) fn depuis_valeur(c: Champs) -> Result<Montants, ErreurSchema> {
        let mut c = c;
        let m = Montants::lire(&mut c, "")?;
        c.terminer()?;
        Ok(m)
    }
}

/// Numéro imprimé d'un document dérivé de `(source_id, num_doc)` (MS § 3.2, D-INA-10 : 8 chiffres
/// minimum) : `P-E01-P03` → `E01-P03-00012345`, `F-E01-P03` → `F-E01-P03-00000042`,
/// `WEB-BOUTIQUE` → `WBOUTIQUE-00009876` (hypothèse : l'établissement d'un poste virtuel n'est pas
/// dans son identifiant), sources serveur : identifiant complet.
#[must_use]
pub fn numero_document(source_id: &SourceId, num_doc: NumDoc) -> String {
    let s = source_id.as_str();
    let n = num_doc.get();
    match source_id.nature() {
        NatureSource::Poste => format!("{}-{n:08}", s.strip_prefix("P-").unwrap_or(s)),
        NatureSource::Formation => format!("{s}-{n:08}"),
        NatureSource::Web => format!("W{}-{n:08}", s.strip_prefix("WEB-").unwrap_or(s)),
        NatureSource::ServeurEtablissement | NatureSource::ServeurAssujetti => {
            format!("{s}-{n:08}")
        }
    }
}

/// Référence cryptographique à un document (`ref` d'une correction, `lien` d'un échange).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefDocument {
    /// Source de l'original.
    pub source_id: SourceId,
    /// Position dans la chaîne de la source.
    pub seq: Seq,
    /// Numéro imprimé.
    pub numero: String,
    /// Hash de l'original (fige son contenu, I-INA-06).
    pub hash: Empreinte512,
}

impl RefDocument {
    /// Référence d'un enregistrement scellé (numéro dérivé de `num_doc`).
    #[must_use]
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Self {
        RefDocument {
            source_id: enr.en_tete.source_id.clone(),
            seq: enr.en_tete.seq,
            numero: numero_document(&enr.en_tete.source_id, enr.en_tete.num_doc),
            hash: enr.hash,
        }
    }

    pub(crate) fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("source_id", self.source_id.as_str())
            .val("seq", entier_u64(self.seq.get()))
            .ch("numero", &self.numero)
            .ch("hash", &self.hash.en_hex())
            .fin()
    }

    pub(crate) fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let r = RefDocument {
            source_id: c.source("source_id")?,
            seq: c.seq("seq")?,
            numero: c.chaine("numero")?,
            hash: c.empreinte("hash")?,
        };
        c.terminer()?;
        Ok(r)
    }
}

/// Identité de l'établissement, recopiée (autoportance, LNE 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Etablissement {
    /// SIREN de l'assujetti.
    pub siren: Siren,
    /// SIRET de l'établissement (14 chiffres).
    pub siret: String,
    /// Nom commercial.
    pub nom: String,
    /// Adresse postale (une ligne).
    pub adresse: String,
}

impl Etablissement {
    pub(crate) fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ch("siren", self.siren.as_str())
            .ch("siret", &self.siret)
            .ch("nom", &self.nom)
            .ch("adresse", &self.adresse)
            .fin()
    }

    pub(crate) fn lire(mut c: Champs) -> Result<Self, ErreurSchema> {
        let e = Etablissement {
            siren: Siren::nouveau(&c.chaine("siren")?)?,
            siret: c.chaine("siret")?,
            nom: c.chaine("nom")?,
            adresse: c.chaine("adresse")?,
        };
        c.terminer()?;
        Ok(e)
    }

    pub(crate) fn valider(&self) -> Result<(), ErreurTicket> {
        let siret_ok = self.siret.len() == 14
            && self.siret.bytes().all(|b| b.is_ascii_digit())
            && self.siret.starts_with(self.siren.as_str());
        exiger(siret_ok, "LNE-3", "SIRET invalide ou hors SIREN")?;
        exiger(
            texte_valide(&self.nom, LONGUEUR_MAX_TEXTE)
                && texte_valide(&self.adresse, LONGUEUR_MAX_TEXTE),
            "LNE-3",
            "nom ou adresse de l'établissement",
        )
    }
}

pub(crate) fn valeur_operateur(o: &RefOperateur) -> ValeurCanonique {
    Objet::new()
        .ch("id", &o.id)
        .ch("nom_affiche", &o.nom_affiche)
        .fin()
}

pub(crate) fn lire_operateur(mut c: Champs) -> Result<RefOperateur, ErreurSchema> {
    let o = RefOperateur {
        id: c.chaine("id")?,
        nom_affiche: c.chaine("nom_affiche")?,
    };
    c.terminer()?;
    Ok(o)
}

/// Article cité (traçabilité).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArticleRef {
    /// Identifiant (UUID textuel).
    pub id: String,
    /// Version de l'article.
    pub version: u32,
}

/// Explication du taux recopiée (D-CAT-22, hypothèse retenue ; TECH-CAT-21).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplicationTaux {
    /// Code de taux (`NORMAL`, `REDUIT`…).
    pub code_taux: String,
    /// Catégorie UNTDID 5305 (`S`, `Z`…).
    pub categorie_tva: String,
    /// Code VATEX d'exonération.
    pub vatex: Option<String>,
    /// Mention imprimée.
    pub mention: Option<String>,
    /// Code de la classe fiscale.
    pub classe_fiscale: String,
    /// Régime de consommation retenu.
    pub regime_conso: String,
    /// Version de la règle de TVA lue.
    pub version_regle: u32,
    /// Version de la série de taux lue.
    pub version_taux: u32,
}

/// Origine du prix unitaire (D-CAT-22).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginePrix {
    /// `LISTE`, `ETIQUETTE`, `PRIX_LIBRE` ou `VENTILATION_MENU`.
    pub type_origine: String,
    /// Code de la liste de prix (`LISTE`).
    pub liste: Option<String>,
    /// Version de la série de prix (`LISTE`).
    pub version_prix: Option<u32>,
    /// Palier retenu en millièmes (`LISTE`).
    pub palier_milli: Option<i64>,
    /// Code de l'article menu (`VENTILATION_MENU`).
    pub menu: Option<String>,
    /// Méthode de ventilation (`VENTILATION_MENU`, D-MET-06).
    pub methode: Option<String>,
}

/// Remise de ligne recopiée (D-CAT-22), montant ≥ 0 sur une vente, ≤ 0 sur une correction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemiseLigne {
    /// `PROMOTION` ou `MANUELLE`.
    pub origine: String,
    /// Code de la règle de prix (promotion).
    pub code: Option<String>,
    /// Version de la règle de prix (promotion).
    pub version: Option<u32>,
    /// Motif (remise manuelle).
    pub motif: Option<String>,
    /// Libellé imprimé.
    pub libelle: String,
    /// Montant dans la base du ticket.
    pub montant: i64,
}

/// Ligne de ticket (MS § 3.4.1, catalogue § 7.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LigneTicket {
    /// Numéro (strictement croissant).
    pub num: u32,
    /// Ligne parent (menu, option).
    pub parent_num: Option<u32>,
    /// Ligne de l'original (obligatoire sur une correction).
    pub ref_num: Option<u32>,
    /// Rôle.
    pub role: RoleLigne,
    /// Article cité.
    pub article_ref: ArticleRef,
    /// Code de l'article.
    pub code_article: String,
    /// Libellé recopié.
    pub libelle: String,
    /// Code de la catégorie.
    pub categorie: String,
    /// Unité (code UN/ECE recopié sous forme de code Tilo).
    pub unite: String,
    /// Nature d'opération (`BIEN` / `SERVICE`, D-CAT-01).
    pub nature_operation: String,
    /// Quantité en millièmes (négative sur une correction).
    pub quantite_milli: i64,
    /// Prix unitaire dans la base du ticket (≥ 0).
    pub pu: i64,
    /// Origine du prix.
    pub origine_prix: OriginePrix,
    /// Prix affiché du menu (ligne `COMPOSITION`).
    pub pu_affiche: Option<i64>,
    /// PU du référentiel si le prix a été modifié à la volée.
    pub prix_reference: Option<i64>,
    /// Motif de la modification de prix.
    pub motif_prix: Option<String>,
    /// Prix de référence annoncé (prix barré).
    pub prix_barre: Option<i64>,
    /// Taux en points de base (absent pour une ligne `COMPOSITION`).
    pub taux_tva_bp: Option<u32>,
    /// Explication du taux.
    pub taux: Option<ExplicationTaux>,
    /// Brut.
    pub brut: i64,
    /// Remises de ligne.
    pub remises: Vec<RemiseLigne>,
    /// Somme des remises de ligne.
    pub remise: i64,
    /// Montants avant remise de ticket (`total_ht`, `total_tva`, `total_ttc`).
    pub total: Montants,
    /// Part de chaque remise de ticket (D-MET-09).
    pub parts_remise_ticket: Vec<i64>,
    /// Somme des parts.
    pub part_remise_ticket: i64,
    /// Montants après remise de ticket (`net_ht`, `net_tva`, `net_ttc`).
    pub net: Montants,
    /// Régime au regard du CA.
    pub regime: RegimeLigne,
}

/// Montants d'un taux (`tva[]`, ventilation d'une remise de ticket).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LigneTva {
    /// Taux en points de base.
    pub taux_tva_bp: u32,
    /// Montants (`base_ht`, `tva`, `ttc`).
    pub montants: Montants,
}

impl LigneTva {
    fn valeur(&self) -> ValeurCanonique {
        Objet::new()
            .ent("taux_tva_bp", i64::from(self.taux_tva_bp))
            .ent("base_ht", self.montants.ht)
            .ent("tva", self.montants.tva)
            .ent("ttc", self.montants.ttc)
            .fin()
    }

    fn lire(v: ValeurCanonique, contexte: &'static str) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(v, contexte)?;
        let l = LigneTva {
            taux_tva_bp: c.naturel("taux_tva_bp")?,
            montants: Montants {
                ht: c.entier("base_ht")?,
                tva: c.entier("tva")?,
                ttc: c.entier("ttc")?,
            },
        };
        c.terminer()?;
        Ok(l)
    }
}

/// Remise de ticket et sa ventilation par taux (`remises_globales[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemiseGlobale {
    /// Libellé.
    pub libelle: String,
    /// Motif.
    pub motif: Option<String>,
    /// Montant dans la base du ticket (= Σ des parts, I-VEN-11).
    pub montant: i64,
    /// Ventilation par taux.
    pub ventilation: Vec<LigneTva>,
}

/// Règlement (MS § 3.4.1) : `Σ (montant − rendu) = totaux.ttc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reglement {
    /// Numéro.
    pub num: u32,
    /// Code du moyen de paiement (liste ouverte du référentiel ; `AVOIR_EMIS`, `AVOIR_UTILISE`…).
    pub moyen: String,
    /// Montant (négatif pour un remboursement).
    pub montant: i64,
    /// Rendu (≥ 0, espèces seulement, jamais sur une correction).
    pub rendu: i64,
    /// Référence externe (autorisation TPE, n° de chèque).
    pub ref_externe: Option<String>,
}

/// Données d'une correction (IN § 4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Correction {
    /// Type de correction.
    pub type_correction: TypeCorrection,
    /// Document d'origine (`ref`).
    pub origine: RefDocument,
    /// Code du motif (liste fermée versionnée).
    pub motif_code: String,
    /// Texte du motif (obligatoire si `AUTRE`).
    pub motif: Option<String>,
    /// Responsable ayant autorisé la correction (D-INA-06).
    pub responsable: Option<RefOperateur>,
    /// L'original appartient à une période close (rubrique du Z).
    pub origine_periode_close: bool,
}

/// Canon `TICKET`, `canon_v = 1` (**provisoire**, D-CERT-03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketCanonV1 {
    /// Mode (formation ⇔ source `F-*`).
    pub mode: Mode,
    /// Nature.
    pub nature: NatureTicket,
    /// Correction (obligatoire si nature ≠ `VENTE`, ou ré-émission).
    pub correction: Option<Correction>,
    /// Forme.
    pub forme: FormeTicket,
    /// Lien d'échange : la `VENTE` cite le `RETOUR` scellé juste avant.
    pub lien: Option<RefDocument>,
    /// Établissement.
    pub etablissement: Etablissement,
    /// Source émettrice (poste physique, poste virtuel web, poste de formation).
    pub poste: SourceId,
    /// Libellé du poste.
    pub libelle_poste: String,
    /// Opérateur (D-STO-09).
    pub operateur: Option<RefOperateur>,
    /// Session de caisse.
    pub session: Option<RefSession>,
    /// Horodatage d'émission.
    pub horodatage: Horodatage,
    /// Décalage local en minutes.
    pub tz_min: i16,
    /// Journée commerciale.
    pub date_metier: DateMetier,
    /// Base de calcul.
    pub base_calcul: BaseCalcul,
    /// Version du moteur de calcul métier qui a produit les montants.
    pub moteur_v: u16,
    /// Lignes.
    pub lignes: Vec<LigneTicket>,
    /// Remises de ticket.
    pub remises_globales: Vec<RemiseGlobale>,
    /// Ventilation par taux (une entrée par taux, triée).
    pub tva: Vec<LigneTva>,
    /// Totaux.
    pub totaux: Montants,
    /// Règlements.
    pub reglements: Vec<Reglement>,
    /// Pseudonyme du client.
    pub client_ref: Option<String>,
    /// Version logicielle (CLAUDE.md règle 10).
    pub version_logicielle: VersionLogicielle,
    /// Poste hors ligne au moment de la vente (LNE 9).
    pub hors_ligne: bool,
}

/// Erreurs du canon `TICKET`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurTicket {
    /// Schéma.
    #[error(transparent)]
    Schema(#[from] ErreurSchema),
    /// Règle fiscale ou invariant violé.
    #[error("{invariant} : {detail}")]
    Incoherence {
        /// Identifiant d'exigence ou d'invariant.
        invariant: &'static str,
        /// Détail.
        detail: String,
    },
    /// Ticket présenté à la chaîne d'une autre source.
    #[error("ticket du poste {ticket} présenté à la chaîne {chaine}")]
    SourceIncoherente {
        /// Poste du ticket.
        ticket: String,
        /// Source de la chaîne.
        chaine: String,
    },
    /// Échec du scellement.
    #[error(transparent)]
    Scellement(#[from] ErreurScellement),
}

pub(crate) fn exiger(
    condition: bool,
    invariant: &'static str,
    detail: impl Into<String>,
) -> Result<(), ErreurTicket> {
    if condition {
        Ok(())
    } else {
        Err(ErreurTicket::Incoherence {
            invariant,
            detail: detail.into(),
        })
    }
}

fn calc<T>(r: Result<T, ErreurSchema>, invariant: &'static str) -> Result<T, ErreurTicket> {
    r.map_err(|e| ErreurTicket::Incoherence {
        invariant,
        detail: e.to_string(),
    })
}

fn ajouter_taux(
    m: &mut std::collections::BTreeMap<u32, Montants>,
    taux: u32,
    x: &Montants,
) -> Result<(), ErreurSchema> {
    let e = m.entry(taux).or_insert(Montants::ZERO);
    *e = e.plus(x)?;
    Ok(())
}

impl TicketCanonV1 {
    /// Type de correction, s'il y en a une.
    #[must_use]
    pub fn type_correction(&self) -> Option<TypeCorrection> {
        self.correction.as_ref().map(|c| c.type_correction)
    }

    /// Valide les règles fiscales du ticket, sans relire le catalogue ni d'autre enregistrement.
    pub fn valider(&self) -> Result<(), ErreurTicket> {
        // CLAUDE.md règle 4, INV-CLO-13 : formation ⇔ source F-*.
        exiger(
            self.mode == self.poste.mode(),
            "INV-CLO-13",
            format!("mode {} sur la source {}", self.mode.code(), self.poste),
        )?;
        exiger(
            matches!(
                self.poste.nature(),
                NatureSource::Poste | NatureSource::Web | NatureSource::Formation
            ),
            "MS-3.2",
            format!("la source {} n'émet pas de ticket", self.poste),
        )?;
        exiger(
            (-720..=840).contains(&self.tz_min),
            "MS-4.1",
            "tz_min hors de −720..=840",
        )?;
        exiger(
            texte_valide(&self.libelle_poste, LONGUEUR_MAX_TEXTE),
            "MS-4.1",
            "libellé du poste",
        )?;
        self.etablissement.valider()?;
        self.valider_correction()?;
        self.valider_lignes()?;
        self.valider_totaux()
    }

    fn valider_correction(&self) -> Result<(), ErreurTicket> {
        let tc = self.type_correction();
        let admis = match self.nature {
            NatureTicket::Vente => matches!(tc, None | Some(TypeCorrection::Reemission)),
            NatureTicket::Annulation => matches!(
                tc,
                Some(TypeCorrection::AnnulationTotale | TypeCorrection::CorrectionReglement)
            ),
            NatureTicket::Retour => matches!(
                tc,
                Some(TypeCorrection::RetourPartiel | TypeCorrection::RetourEchange)
            ),
        };
        exiger(
            admis,
            "INV-INALT-05",
            format!(
                "type_correction {:?} incompatible avec la nature {}",
                tc.map(TypeCorrection::code),
                self.nature.code()
            ),
        )?;
        if let Some(c) = &self.correction {
            exiger(
                code_valide(&c.motif_code),
                "INV-INALT-05",
                "motif_code obligatoire",
            )?;
            exiger(
                c.motif_code != "AUTRE" || c.motif.is_some(),
                "INV-INALT-05",
                "motif obligatoire pour AUTRE",
            )?;
            if let Some(m) = &c.motif {
                exiger(
                    texte_valide(m, LONGUEUR_MAX_TEXTE),
                    "MS-4.1",
                    "motif trop long",
                )?;
            }
            // INV-CLO-13 : jamais de référence croisée réel / formation.
            exiger(
                c.origine.source_id.mode() == self.mode,
                "INV-CLO-13",
                "document d'origine d'un autre mode",
            )?;
        }
        if let Some(l) = &self.lien {
            exiger(
                self.nature == NatureTicket::Vente && l.source_id.mode() == self.mode,
                "INV-INALT-05",
                "lien d'échange réservé à une vente du même mode",
            )?;
        }
        Ok(())
    }

    fn valider_lignes(&self) -> Result<(), ErreurTicket> {
        let vente = self.nature == NatureTicket::Vente;
        let correction = self.correction.is_some() && !vente;
        exiger(!self.lignes.is_empty(), "INV-04", "ticket sans ligne")?;
        let k = self.remises_globales.len();
        let mut precedent: Option<u32> = None;
        let mut nums = std::collections::BTreeSet::new();
        for l in &self.lignes {
            let n = l.num;
            exiger(
                precedent.is_none_or(|p| p < n),
                "I-VEN-09",
                format!("numéros non croissants à {n}"),
            )?;
            precedent = Some(n);
            if let Some(p) = l.parent_num {
                exiger(
                    nums.contains(&p),
                    "I-VEN-09",
                    format!("ligne {n} : parent inconnu"),
                )?;
            }
            nums.insert(n);
            exiger(
                !correction || l.ref_num.is_some(),
                "INV-INALT-06",
                format!("ligne {n} : ref_num obligatoire sur une correction"),
            )?;
            exiger(
                texte_valide(&l.libelle, LONGUEUR_MAX_TEXTE)
                    && code_valide(&l.unite)
                    && code_valide(&l.nature_operation)
                    && !l.code_article.is_empty()
                    && !l.categorie.is_empty(),
                "LEG-TICKET-01",
                format!("ligne {n} : libellé, unité ou codes recopiés"),
            )?;
            exiger(l.pu >= 0, "I-VEN-03", format!("ligne {n} : PU négatif"))?;
            let somme_remises = calc(
                l.remises.iter().try_fold(0, |a, r| somme(a, r.montant)),
                "I-VEN-02",
            )?;
            exiger(
                somme_remises == l.remise,
                "I-VEN-02",
                format!("ligne {n} : Σ remises"),
            )?;
            let somme_parts = calc(
                l.parts_remise_ticket
                    .iter()
                    .try_fold(0, |a, p| somme(a, *p)),
                "I-VEN-11",
            )?;
            exiger(
                somme_parts == l.part_remise_ticket && l.parts_remise_ticket.len() == k,
                "I-VEN-11",
                format!("ligne {n} : parts de remise de ticket"),
            )?;
            if l.role == RoleLigne::Composition {
                exiger(
                    l.taux_tva_bp.is_none()
                        && l.taux.is_none()
                        && l.brut == 0
                        && l.remise == 0
                        && l.part_remise_ticket == 0
                        && l.total == Montants::ZERO
                        && l.net == Montants::ZERO,
                    "I-VEN-02",
                    format!("ligne {n} : COMPOSITION à montants non nuls"),
                )?;
                continue;
            }
            exiger(
                l.taux_tva_bp.is_some_and(|t| t <= 10_000) && l.taux.is_some(),
                "I-VEN-01",
                format!("ligne {n} : taux absent"),
            )?;
            exiger(
                l.total.est_coherent() && l.net.est_coherent(),
                "INV-04",
                format!("ligne {n} : ttc ≠ ht + tva"),
            )?;
            let signes = if vente {
                l.quantite_milli > 0 && l.brut >= 0 && l.remise >= 0 && l.net.ttc >= 0
            } else {
                l.quantite_milli < 0 && l.brut <= 0 && l.remise <= 0 && l.net.ttc <= 0
            };
            exiger(
                signes,
                "CL-I-04",
                format!("ligne {n} : signes incohérents avec la nature"),
            )?;
        }
        Ok(())
    }

    fn valider_totaux(&self) -> Result<(), ErreurTicket> {
        use std::collections::BTreeMap;
        // INV-04 : tva[] = Σ net par taux ; une entrée par taux, triée (I-VEN-05).
        let mut attendu: BTreeMap<u32, Montants> = BTreeMap::new();
        let mut somme_lignes_ttc = 0i64;
        for l in &self.lignes {
            if let Some(t) = l.taux_tva_bp {
                calc(ajouter_taux(&mut attendu, t, &l.net), "INV-04")?;
                somme_lignes_ttc = calc(somme(somme_lignes_ttc, l.total.ttc), "INV-04")?;
            }
        }
        let stocke: BTreeMap<u32, Montants> = self
            .tva
            .iter()
            .map(|v| (v.taux_tva_bp, v.montants))
            .collect();
        exiger(
            stocke.len() == self.tva.len()
                && self.tva.windows(2).all(|w| match w {
                    [a, b] => a.taux_tva_bp < b.taux_tva_bp,
                    _ => true,
                }),
            "I-VEN-05",
            "tva[] non trié ou taux en double",
        )?;
        exiger(stocke == attendu, "INV-04", "tva[] ≠ Σ des lignes par taux")?;
        let total_tva = calc(
            self.tva
                .iter()
                .try_fold(Montants::ZERO, |a, v| a.plus(&v.montants)),
            "INV-04",
        )?;
        exiger(total_tva == self.totaux, "INV-04", "totaux ≠ Σ tva[]")?;
        exiger(self.totaux.est_coherent(), "INV-04", "ttc ≠ ht + tva")?;
        let mut remises_ttc = 0i64;
        for (i, r) in self.remises_globales.iter().enumerate() {
            let parts = calc(
                self.lignes.iter().try_fold(0, |a, l| {
                    somme(a, l.parts_remise_ticket.get(i).copied().unwrap_or(0))
                }),
                "I-VEN-11",
            )?;
            exiger(
                parts == r.montant && texte_valide(&r.libelle, LONGUEUR_MAX_TEXTE),
                "I-VEN-11",
                format!("remise de ticket {i} : Σ parts ≠ montant"),
            )?;
            for v in &r.ventilation {
                exiger(v.montants.est_coherent(), "INV-04", "ventilation de remise")?;
                remises_ttc = calc(somme(remises_ttc, v.montants.ttc), "INV-04")?;
            }
        }
        exiger(
            calc(
                crate::schema::difference(somme_lignes_ttc, remises_ttc),
                "INV-04",
            )? == self.totaux.ttc,
            "INV-04",
            "ttc ≠ Σ lignes − remises",
        )?;
        // CL I-04 : signes imposés.
        let signe_ok = match self.nature {
            NatureTicket::Vente => self.totaux.ttc >= 0,
            NatureTicket::Annulation | NatureTicket::Retour => self.totaux.ttc <= 0,
        };
        exiger(
            signe_ok,
            "CL-I-04",
            "signe du total incohérent avec la nature",
        )?;
        // INV-04 : Σ (montant − rendu) = ttc ; rendu ≥ 0, ≤ |montant|, jamais sur une correction.
        let mut encaisse = 0i64;
        let vente = self.nature == NatureTicket::Vente;
        for r in &self.reglements {
            exiger(
                code_valide(&r.moyen),
                "CL-3.4",
                format!("règlement {} : moyen invalide", r.num),
            )?;
            exiger(
                r.rendu >= 0
                    && r.montant.checked_abs().is_some_and(|a| r.rendu <= a)
                    && (vente || r.rendu == 0),
                "I-VEN-07",
                format!("règlement {} : rendu", r.num),
            )?;
            encaisse = calc(
                somme(
                    encaisse,
                    calc(crate::schema::difference(r.montant, r.rendu), "INV-04")?,
                ),
                "INV-04",
            )?;
        }
        exiger(
            encaisse == self.totaux.ttc,
            "INV-04",
            format!("Σ règlements {encaisse} ≠ total {}", self.totaux.ttc),
        )
    }

    /// Valeur canonique `TicketCanonV1`.
    #[must_use]
    pub fn en_valeur(&self) -> ValeurCanonique {
        let mut o = Objet::new();
        o.ch("t", TypeEnr::TICKET.as_str())
            .ent("v", i64::from(CANON_V))
            .ch("mode", self.mode.code())
            .ch("nature", self.nature.code())
            .ch("forme", self.forme.code())
            .val("etablissement", self.etablissement.valeur())
            .val(
                "poste",
                Objet::new()
                    .ch("source_id", self.poste.as_str())
                    .ch("libelle", &self.libelle_poste)
                    .fin(),
            )
            .opt_val("operateur", self.operateur.as_ref().map(valeur_operateur))
            .opt_val(
                "session",
                self.session.as_ref().map(|s| {
                    Objet::new()
                        .ch("source_id", s.source_id.as_str())
                        .val("seq", entier_u64(s.seq.get()))
                        .fin()
                }),
            )
            .ch("horodatage", &self.horodatage.en_rfc3339())
            .ent("tz_min", i64::from(self.tz_min))
            .ch("date_metier", &self.date_metier.en_texte())
            .ch("devise", DEVISE)
            .ch("base_calcul", self.base_calcul.code())
            .ent("moteur_v", i64::from(self.moteur_v))
            .val(
                "lignes",
                ValeurCanonique::Tableau(self.lignes.iter().map(valeur_ligne).collect()),
            )
            .val(
                "remises_globales",
                ValeurCanonique::Tableau(
                    self.remises_globales
                        .iter()
                        .map(|r| {
                            Objet::new()
                                .ch("libelle", &r.libelle)
                                .opt_ch("motif", r.motif.as_deref())
                                .ent("montant", r.montant)
                                .val(
                                    "ventilation",
                                    ValeurCanonique::Tableau(
                                        r.ventilation.iter().map(LigneTva::valeur).collect(),
                                    ),
                                )
                                .fin()
                        })
                        .collect(),
                ),
            )
            .val(
                "tva",
                ValeurCanonique::Tableau(self.tva.iter().map(LigneTva::valeur).collect()),
            )
            .val("totaux", self.totaux.valeur())
            .val(
                "reglements",
                ValeurCanonique::Tableau(
                    self.reglements
                        .iter()
                        .map(|r| {
                            Objet::new()
                                .ent("num", i64::from(r.num))
                                .ch("moyen", &r.moyen)
                                .ent("montant", r.montant)
                                .ent("rendu", r.rendu)
                                .opt_ch("ref_externe", r.ref_externe.as_deref())
                                .fin()
                        })
                        .collect(),
                ),
            )
            .opt_ch("client_ref", self.client_ref.as_deref())
            .ch("version_logicielle", self.version_logicielle.as_str())
            .bool("hors_ligne", self.hors_ligne)
            .opt_val("lien", self.lien.as_ref().map(RefDocument::valeur));
        if let Some(c) = &self.correction {
            o.ch("type_correction", c.type_correction.code())
                .val("ref", c.origine.valeur())
                .ch("motif_code", &c.motif_code)
                .opt_ch("motif", c.motif.as_deref())
                .opt_val("responsable", c.responsable.as_ref().map(valeur_operateur))
                .bool("origine_periode_close", c.origine_periode_close);
        }
        o.fin()
    }

    /// Octets canoniques (valide d'abord le ticket).
    pub fn canoniser(&self) -> Result<Vec<u8>, ErreurTicket> {
        self.valider()?;
        Ok(canon::encoder(&self.en_valeur()).map_err(ErreurSchema::from)?)
    }

    /// Relit un canon `TICKET` (strict : champ inconnu refusé). Ne valide pas les règles
    /// fiscales : appeler [`TicketCanonV1::valider`].
    pub fn depuis_canon(octets: &[u8]) -> Result<Self, ErreurSchema> {
        let mut c = Champs::depuis(canon::decoder(octets)?, "ticket")?;
        if c.chaine("t")? != TypeEnr::TICKET.as_str() {
            return Err(invalide("t", "TICKET attendu"));
        }
        if c.entier("v")? != i64::from(CANON_V) {
            return Err(invalide("v", "version de canon non prise en charge"));
        }
        let mode_texte = c.chaine("mode")?;
        let mode = Mode::depuis_code(&mode_texte).ok_or_else(|| invalide("mode", mode_texte))?;
        let nature = lire_enum(&mut c, "nature", NatureTicket::depuis_code)?;
        let forme = lire_enum(&mut c, "forme", FormeTicket::depuis_code)?;
        let etablissement = Etablissement::lire(c.objet("etablissement")?)?;
        let mut poste = c.objet("poste")?;
        let poste_id = poste.source("source_id")?;
        let libelle_poste = poste.chaine("libelle")?;
        poste.terminer()?;
        let operateur = c.objet_opt("operateur")?.map(lire_operateur).transpose()?;
        let session = match c.objet_opt("session")? {
            None => None,
            Some(mut s) => {
                let r = RefSession {
                    source_id: s.source("source_id")?,
                    seq: s.seq("seq")?,
                };
                s.terminer()?;
                Some(r)
            }
        };
        let horodatage = c.horodatage("horodatage")?;
        let tz_min = c
            .entier("tz_min")
            .and_then(|n| i16::try_from(n).map_err(|_| invalide("tz_min", "hors plage")))?;
        let date_metier = c.date("date_metier")?;
        if c.chaine("devise")? != DEVISE {
            return Err(invalide("devise", "EUR attendu"));
        }
        let base_calcul = lire_enum(&mut c, "base_calcul", BaseCalcul::depuis_code)?;
        let moteur_v = c.naturel("moteur_v")?;
        let lignes = c
            .tableau("lignes")?
            .into_iter()
            .map(lire_ligne)
            .collect::<Result<Vec<_>, _>>()?;
        let remises_globales = c
            .tableau("remises_globales")?
            .into_iter()
            .map(|v| {
                let mut r = Champs::depuis(v, "remises_globales")?;
                let remise = RemiseGlobale {
                    libelle: r.chaine("libelle")?,
                    motif: r.chaine_opt("motif")?,
                    montant: r.entier("montant")?,
                    ventilation: r
                        .tableau("ventilation")?
                        .into_iter()
                        .map(|v| LigneTva::lire(v, "ventilation"))
                        .collect::<Result<Vec<_>, _>>()?,
                };
                r.terminer()?;
                Ok(remise)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let tva = c
            .tableau("tva")?
            .into_iter()
            .map(|v| LigneTva::lire(v, "tva"))
            .collect::<Result<Vec<_>, _>>()?;
        let totaux = Montants::depuis_valeur(c.objet("totaux")?)?;
        let reglements = c
            .tableau("reglements")?
            .into_iter()
            .map(|v| {
                let mut r = Champs::depuis(v, "reglements")?;
                let reglement = Reglement {
                    num: r.naturel("num")?,
                    moyen: r.chaine("moyen")?,
                    montant: r.entier("montant")?,
                    rendu: r.entier("rendu")?,
                    ref_externe: r.chaine_opt("ref_externe")?,
                };
                r.terminer()?;
                Ok(reglement)
            })
            .collect::<Result<Vec<_>, ErreurSchema>>()?;
        let client_ref = c.chaine_opt("client_ref")?;
        let version_logicielle = VersionLogicielle::nouvelle(&c.chaine("version_logicielle")?)
            .map_err(|e| invalide("version_logicielle", e.to_string()))?;
        let hors_ligne = c.booleen("hors_ligne")?;
        let lien = c.objet_opt("lien")?.map(RefDocument::lire).transpose()?;
        let correction = match c.chaine_opt("type_correction")? {
            None => None,
            Some(tc) => Some(Correction {
                type_correction: TypeCorrection::depuis_code(&tc)
                    .ok_or_else(|| invalide("type_correction", tc))?,
                origine: RefDocument::lire(c.objet("ref")?)?,
                motif_code: c.chaine("motif_code")?,
                motif: c.chaine_opt("motif")?,
                responsable: c
                    .objet_opt("responsable")?
                    .map(lire_operateur)
                    .transpose()?,
                origine_periode_close: c.booleen("origine_periode_close")?,
            }),
        };
        c.terminer()?;
        Ok(TicketCanonV1 {
            mode,
            nature,
            correction,
            forme,
            lien,
            etablissement,
            poste: poste_id,
            libelle_poste,
            operateur,
            session,
            horodatage,
            tz_min,
            date_metier,
            base_calcul,
            moteur_v,
            lignes,
            remises_globales,
            tva,
            totaux,
            reglements,
            client_ref,
            version_logicielle,
            hors_ligne,
        })
    }

    /// Relit le ticket d'un enregistrement scellé (type `TICKET` exigé, poste = source de la chaîne).
    pub fn depuis_enregistrement(enr: &EnregistrementScelle) -> Result<Self, ErreurTicket> {
        if enr.en_tete.type_enr != TypeEnr::TICKET {
            return Err(invalide("type_enr", "TICKET attendu").into());
        }
        let t = Self::depuis_canon(&enr.canon)?;
        if t.poste != enr.en_tete.source_id {
            return Err(ErreurTicket::SourceIncoherente {
                ticket: t.poste.as_str().to_owned(),
                chaine: enr.en_tete.source_id.as_str().to_owned(),
            });
        }
        Ok(t)
    }
}

pub(crate) fn lire_enum<T>(
    c: &mut Champs,
    cle: &'static str,
    f: impl Fn(&str) -> Option<T>,
) -> Result<T, ErreurSchema> {
    let texte = c.chaine(cle)?;
    f(&texte).ok_or_else(|| invalide(cle, texte))
}

fn valeur_ligne(l: &LigneTicket) -> ValeurCanonique {
    let mut o = Objet::new();
    o.ent("num", i64::from(l.num))
        .opt_ent("parent_num", l.parent_num.map(i64::from))
        .opt_ent("ref_num", l.ref_num.map(i64::from))
        .ch("role", l.role.code())
        .val(
            "article_ref",
            Objet::new()
                .ch("id", &l.article_ref.id)
                .ent("version", i64::from(l.article_ref.version))
                .fin(),
        )
        .ch("code_article", &l.code_article)
        .ch("libelle", &l.libelle)
        .ch("categorie", &l.categorie)
        .ch("unite", &l.unite)
        .ch("nature_operation", &l.nature_operation)
        .ent("quantite_milli", l.quantite_milli)
        .ent("pu", l.pu)
        .val(
            "origine_prix",
            Objet::new()
                .ch("type", &l.origine_prix.type_origine)
                .opt_ch("liste", l.origine_prix.liste.as_deref())
                .opt_ent("version_prix", l.origine_prix.version_prix.map(i64::from))
                .opt_ent("palier_milli", l.origine_prix.palier_milli)
                .opt_ch("menu", l.origine_prix.menu.as_deref())
                .opt_ch("methode", l.origine_prix.methode.as_deref())
                .fin(),
        )
        .opt_ent("pu_affiche", l.pu_affiche)
        .opt_ent("prix_reference", l.prix_reference)
        .opt_ch("motif_prix", l.motif_prix.as_deref())
        .opt_ent("prix_barre", l.prix_barre)
        .opt_ent("taux_tva_bp", l.taux_tva_bp.map(i64::from))
        .opt_val(
            "taux",
            l.taux.as_ref().map(|t| {
                Objet::new()
                    .ch("code_taux", &t.code_taux)
                    .ch("categorie_tva", &t.categorie_tva)
                    .opt_ch("vatex", t.vatex.as_deref())
                    .opt_ch("mention", t.mention.as_deref())
                    .ch("classe_fiscale", &t.classe_fiscale)
                    .ch("regime_conso", &t.regime_conso)
                    .ent("version_regle", i64::from(t.version_regle))
                    .ent("version_taux", i64::from(t.version_taux))
                    .fin()
            }),
        )
        .ent("brut", l.brut)
        .val(
            "remises",
            ValeurCanonique::Tableau(
                l.remises
                    .iter()
                    .map(|r| {
                        Objet::new()
                            .ch("origine", &r.origine)
                            .opt_ch("code", r.code.as_deref())
                            .opt_ent("version", r.version.map(i64::from))
                            .opt_ch("motif", r.motif.as_deref())
                            .ch("libelle", &r.libelle)
                            .ent("montant", r.montant)
                            .fin()
                    })
                    .collect(),
            ),
        )
        .ent("remise", l.remise)
        .val(
            "parts_remise_ticket",
            ValeurCanonique::Tableau(
                l.parts_remise_ticket
                    .iter()
                    .map(|p| ValeurCanonique::Entier(*p))
                    .collect(),
            ),
        )
        .ent("part_remise_ticket", l.part_remise_ticket)
        .ch("regime", l.regime.code());
    l.total.ecrire(&mut o, "total_");
    l.net.ecrire(&mut o, "net_");
    o.fin()
}

fn lire_ligne(v: ValeurCanonique) -> Result<LigneTicket, ErreurSchema> {
    let mut c = Champs::depuis(v, "lignes")?;
    let mut a = c.objet("article_ref")?;
    let article_ref = ArticleRef {
        id: a.chaine("id")?,
        version: a.naturel("version")?,
    };
    a.terminer()?;
    let mut op = c.objet("origine_prix")?;
    let origine_prix = OriginePrix {
        type_origine: op.code("type")?,
        liste: op.chaine_opt("liste")?,
        version_prix: op.naturel_opt("version_prix")?,
        palier_milli: op.entier_opt("palier_milli")?,
        menu: op.chaine_opt("menu")?,
        methode: op.code_opt("methode")?,
    };
    op.terminer()?;
    let taux = match c.objet_opt("taux")? {
        None => None,
        Some(mut t) => {
            let e = ExplicationTaux {
                code_taux: t.code("code_taux")?,
                categorie_tva: t.code("categorie_tva")?,
                vatex: t.chaine_opt("vatex")?,
                mention: t.chaine_opt("mention")?,
                classe_fiscale: t.chaine("classe_fiscale")?,
                regime_conso: t.code("regime_conso")?,
                version_regle: t.naturel("version_regle")?,
                version_taux: t.naturel("version_taux")?,
            };
            t.terminer()?;
            Some(e)
        }
    };
    let remises = c
        .tableau("remises")?
        .into_iter()
        .map(|v| {
            let mut r = Champs::depuis(v, "remises")?;
            let remise = RemiseLigne {
                origine: r.code("origine")?,
                code: r.chaine_opt("code")?,
                version: r.naturel_opt("version")?,
                motif: r.chaine_opt("motif")?,
                libelle: r.chaine("libelle")?,
                montant: r.entier("montant")?,
            };
            r.terminer()?;
            Ok(remise)
        })
        .collect::<Result<Vec<_>, ErreurSchema>>()?;
    let parts_remise_ticket = c
        .tableau("parts_remise_ticket")?
        .into_iter()
        .map(|v| {
            v.en_entier()
                .ok_or_else(|| invalide("parts_remise_ticket", "entier attendu"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ligne = LigneTicket {
        num: c.naturel("num")?,
        parent_num: c.naturel_opt("parent_num")?,
        ref_num: c.naturel_opt("ref_num")?,
        role: lire_enum(&mut c, "role", RoleLigne::depuis_code)?,
        article_ref,
        code_article: c.chaine("code_article")?,
        libelle: c.chaine("libelle")?,
        categorie: c.chaine("categorie")?,
        unite: c.code("unite")?,
        nature_operation: c.code("nature_operation")?,
        quantite_milli: c.entier("quantite_milli")?,
        pu: c.entier("pu")?,
        origine_prix,
        pu_affiche: c.entier_opt("pu_affiche")?,
        prix_reference: c.entier_opt("prix_reference")?,
        motif_prix: c.chaine_opt("motif_prix")?,
        prix_barre: c.entier_opt("prix_barre")?,
        taux_tva_bp: c.naturel_opt("taux_tva_bp")?,
        taux,
        brut: c.entier("brut")?,
        remises,
        remise: c.entier("remise")?,
        total: Montants::lire(&mut c, "total_")?,
        parts_remise_ticket,
        part_remise_ticket: c.entier("part_remise_ticket")?,
        net: Montants::lire(&mut c, "net_")?,
        regime: lire_enum(&mut c, "regime", RegimeLigne::depuis_code)?,
    };
    c.terminer()?;
    Ok(ligne)
}

/// Valide et scelle un ticket dans la chaîne de son poste. Ne modifie pas l'état : appeler
/// [`EtatChaine::avancer`] après validation durable (ADR 0002).
pub fn sceller_ticket(
    etat: &EtatChaine,
    ticket: &TicketCanonV1,
    politique: &PolitiqueVerification,
    signataires: &[&dyn Signataire],
) -> Result<EnregistrementScelle, ErreurTicket> {
    if ticket.poste != *etat.source_id() {
        return Err(ErreurTicket::SourceIncoherente {
            ticket: ticket.poste.as_str().to_owned(),
            chaine: etat.source_id().as_str().to_owned(),
        });
    }
    let canon = ticket.canoniser()?;
    Ok(etat.sceller(TypeEnr::TICKET, canon, politique, signataires)?)
}
