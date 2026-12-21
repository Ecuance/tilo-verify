// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Jetons d'horodatage RFC 3161 (archivage.md § 9.4) : extraction du jeton d'une réponse
//! `TimeStampResp` et **vérification** d'un jeton `TimeStampToken` (CMS `SignedData`, RFC 5652)
//! contre l'empreinte SHA-512 attendue.
//!
//! Contrôles : statut accordé, type de contenu `id-ct-TSTInfo`, `messageImprint` = SHA-512
//! attendu (ADR 0001 : SHA-512 seulement), nonce, attributs signés `content-type` et
//! `message-digest`, attribut ESS `signing-certificate-v2` s'il est présent, puis signature de la
//! TSA. Cette version vérifie les signatures **ECDSA P-384** (SHA-384 ou SHA-512) ; une TSA signant
//! avec un autre algorithme donne un jeton dont la signature n'est **pas vérifiée** (avertissement,
//! code 3), jamais un jeton accepté en silence. La signature de la TSA est classique : elle complète
//! les signatures ML-DSA-87 du manifeste et du sceau, elle ne les remplace pas (ADR 0001).
//!
//! Limites (README) : chaîne de certificats de la TSA, liste de confiance eIDAS, LCR et OCSP ne sont
//! pas validées par cette version (validation long terme : AR § 9.4, § 10).

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::OctetString;
use der::oid::ObjectIdentifier;
use der::{Any, Decode, Encode, Sequence, Tag, Tagged};
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha384, Sha512};
use tilo_fiscal::hachage::{Empreinte512, sha512};
use tilo_fiscal::temps::Horodatage;
use x509_cert::Certificate;
use x509_cert::ext::pkix::SubjectKeyIdentifier;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_tsp::cmpv2::status::PkiStatus;
use x509_tsp::{TimeStampResp, TstInfo};

/// SHA-384.
pub const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
/// SHA-512.
pub const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
/// `id-signedData`.
pub const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
/// `id-ct-TSTInfo`.
pub const OID_CT_TSTINFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
/// Attribut `content-type`.
pub const OID_ATTR_CONTENT_TYPE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
/// Attribut `message-digest`.
pub const OID_ATTR_MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
/// Attribut ESS `signing-certificate-v2` (RFC 5035).
pub const OID_ATTR_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
/// `ecdsa-with-SHA384`.
pub const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// `ecdsa-with-SHA512`.
pub const OID_ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
/// Usage étendu `id-kp-timeStamping`.
pub const OID_KP_TIMESTAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");

/// `SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies … OPTIONAL }`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct SigningCertificateV2 {
    /// Identifiants de certificats.
    pub certs: Vec<EssCertIdV2>,
    /// Politiques (non interprétées).
    #[asn1(optional = "true")]
    pub policies: Option<Any>,
}

/// `ESSCertIDv2 ::= SEQUENCE { hashAlgorithm DEFAULT sha256, certHash OCTET STRING, issuerSerial OPTIONAL }`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EssCertIdV2 {
    /// Algorithme (absent = SHA-256, non admis par l'ADR 0001 pour une preuve).
    #[asn1(optional = "true")]
    pub hash_algorithm: Option<AlgorithmIdentifierOwned>,
    /// Empreinte du certificat.
    pub cert_hash: OctetString,
    /// Émetteur et numéro de série (non interprétés).
    #[asn1(optional = "true")]
    pub issuer_serial: Option<Any>,
}

/// Erreur sur un jeton d'horodatage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErreurJeton {
    /// Structure ASN.1 illisible.
    #[error("jeton RFC 3161 illisible : {0}")]
    Illisible(String),
    /// Réponse de la TSA refusée (statut).
    #[error("réponse de la TSA refusée : {0}")]
    Refuse(String),
    /// Jeton incohérent ou falsifié (empreinte, nonce, attributs, signature invalide).
    #[error("jeton RFC 3161 invalide : {0}")]
    Invalide(String),
}

fn illisible(e: impl core::fmt::Display) -> ErreurJeton {
    ErreurJeton::Illisible(e.to_string())
}

fn invalide(detail: impl Into<String>) -> ErreurJeton {
    ErreurJeton::Invalide(detail.into())
}

/// Résultat de la vérification de la signature de la TSA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureTsa {
    /// Signature vérifiée (algorithme).
    Verifiee(&'static str),
    /// Signature non vérifiée par cette version (motif) : avertissement, pas d'acceptation.
    NonVerifiee(String),
}

/// Jeton vérifié.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JetonVerifie {
    /// Date de l'horodatage (`genTime`), RFC 3339 UTC à la milliseconde.
    pub date: String,
    /// Numéro de série du jeton (hexadécimal).
    pub serie: String,
    /// Politique de la TSA (OID).
    pub politique: String,
    /// SHA-512 du certificat de la TSA inclus dans le jeton.
    pub certificat_tsa_sha512: Option<Empreinte512>,
    /// Fin de validité (`notAfter`) du certificat de la TSA, RFC 3339 UTC : un renouvellement
    /// RFC 4998 doit intervenir avant (archivage.md § 10).
    pub certificat_tsa_fin: Option<String>,
    /// Signature de la TSA.
    pub signature: SignatureTsa,
}

/// Extrait le jeton (DER du `ContentInfo`) d'une réponse `TimeStampResp` accordée.
pub fn jeton_depuis_reponse(reponse: &[u8]) -> Result<Vec<u8>, ErreurJeton> {
    let r = TimeStampResp::from_der(reponse).map_err(illisible)?;
    if !matches!(
        r.status.status,
        PkiStatus::Accepted | PkiStatus::GrantedWithMods
    ) {
        return Err(ErreurJeton::Refuse(format!("statut {:?}", r.status.status)));
    }
    let jeton = r
        .time_stamp_token
        .ok_or_else(|| ErreurJeton::Refuse("réponse accordée sans jeton".to_owned()))?;
    jeton.to_der().map_err(illisible)
}

fn octets_any(v: &Any, attendu: Tag, quoi: &str) -> Result<Vec<u8>, ErreurJeton> {
    if v.tag() != attendu {
        return Err(invalide(format!("{quoi} : type ASN.1 inattendu")));
    }
    Ok(v.value().to_vec())
}

fn attribut(signer: &SignerInfo, oid: ObjectIdentifier) -> Result<Option<&Any>, ErreurJeton> {
    let Some(attrs) = &signer.signed_attrs else {
        return Err(invalide("attributs signés absents"));
    };
    let mut trouve = None;
    for a in attrs.iter().filter(|a| a.oid == oid) {
        if trouve.is_some() || a.values.len() != 1 {
            return Err(invalide(format!("attribut {oid} en double ou multivalué")));
        }
        trouve = a.values.iter().next();
    }
    Ok(trouve)
}

fn condensat(oid: ObjectIdentifier, donnees: &[u8]) -> Option<Vec<u8>> {
    if oid == OID_SHA512 {
        Some(Sha512::digest(donnees).to_vec())
    } else if oid == OID_SHA384 {
        Some(Sha384::digest(donnees).to_vec())
    } else {
        None
    }
}

fn certificat_signataire<'a>(sd: &'a SignedData, signer: &SignerInfo) -> Option<&'a Certificate> {
    let certs = sd.certificates.as_ref()?;
    certs.0.iter().find_map(|c| match c {
        CertificateChoices::Certificate(cert) => {
            let tbs = cert.tbs_certificate();
            let correspond = match &signer.sid {
                SignerIdentifier::IssuerAndSerialNumber(isn) => {
                    isn.issuer == *tbs.issuer() && isn.serial_number == *tbs.serial_number()
                }
                SignerIdentifier::SubjectKeyIdentifier(ski) => {
                    matches!(tbs.get_extension::<SubjectKeyIdentifier>(), Ok(Some((_, k))) if k == *ski)
                }
            };
            correspond.then_some(cert)
        }
        CertificateChoices::Other(_) => None,
    })
}

/// Vérifie un jeton (DER du `ContentInfo`) : `messageImprint` = `empreinte` (SHA-512) et, si
/// donné, nonce identique à celui de la requête.
#[allow(clippy::too_many_lines)]
pub fn verifier_jeton(
    jeton: &[u8],
    empreinte: &Empreinte512,
    nonce: Option<&[u8]>,
) -> Result<JetonVerifie, ErreurJeton> {
    let ci = ContentInfo::from_der(jeton).map_err(illisible)?;
    if ci.content_type != OID_SIGNED_DATA {
        return Err(invalide("le jeton n'est pas un SignedData"));
    }
    let sd = SignedData::from_der(&ci.content.to_der().map_err(illisible)?).map_err(illisible)?;
    if sd.encap_content_info.econtent_type != OID_CT_TSTINFO {
        return Err(invalide("contenu encapsulé autre que TSTInfo"));
    }
    let econtent = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| invalide("TSTInfo absent"))?;
    let tst_der = octets_any(econtent, Tag::OctetString, "eContent")?;
    let tst = TstInfo::from_der(&tst_der).map_err(illisible)?;

    // Empreinte horodatée : SHA-512 exigé (ADR 0001).
    if tst.message_imprint.hash_algorithm.oid != OID_SHA512 {
        return Err(invalide(format!(
            "messageImprint en {} au lieu de SHA-512 (ADR 0001)",
            tst.message_imprint.hash_algorithm.oid
        )));
    }
    if tst.message_imprint.hashed_message.as_bytes() != empreinte.octets() {
        return Err(invalide(
            "messageImprint différent du SHA-512 du fichier horodaté (jeton d'un autre fichier ?)",
        ));
    }
    if let Some(n) = nonce
        && tst.nonce.as_ref().map(der::asn1::Int::as_bytes) != Some(n)
    {
        return Err(invalide("nonce différent de celui de la requête"));
    }
    let date = {
        let d = tst.gen_time.to_unix_duration();
        let ms = i64::try_from(d.as_millis()).map_err(|_| invalide("genTime hors plage"))?;
        Horodatage::depuis_ms_unix(ms)
            .map_err(|e| invalide(format!("genTime : {e}")))?
            .en_rfc3339()
    };
    let serie = tst
        .serial_number
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let politique = tst.policy.to_string();

    // Un seul signataire (RFC 3161 § 2.4.2).
    let mut signataires = sd.signer_infos.0.iter();
    let (Some(signer), None) = (signataires.next(), signataires.next()) else {
        return Err(invalide("un et un seul SignerInfo attendu"));
    };
    let ct = attribut(signer, OID_ATTR_CONTENT_TYPE)?
        .ok_or_else(|| invalide("attribut content-type absent"))?;
    let ct_oid = ObjectIdentifier::from_der(&ct.to_der().map_err(illisible)?).map_err(illisible)?;
    if ct_oid != OID_CT_TSTINFO {
        return Err(invalide("attribut content-type différent de id-ct-TSTInfo"));
    }
    let md = attribut(signer, OID_ATTR_MESSAGE_DIGEST)?
        .ok_or_else(|| invalide("attribut message-digest absent"))?;
    let md = octets_any(md, Tag::OctetString, "message-digest")?;

    let cert = certificat_signataire(&sd, signer);
    let certificat_tsa_sha512 = cert
        .map(|c| c.to_der().map(|d| sha512(&d)))
        .transpose()
        .map_err(illisible)?;
    let mut motif_non_verifie: Option<String> = None;
    let digest_oid = signer.digest_alg.oid;
    match condensat(digest_oid, &tst_der) {
        Some(h) if h == md => {}
        Some(_) => {
            return Err(invalide(
                "message-digest différent de l'empreinte du TSTInfo (TSTInfo modifié)",
            ));
        }
        None => {
            motif_non_verifie = Some(format!(
                "algorithme de condensat {digest_oid} de la TSA non pris en charge"
            ));
        }
    }
    // ESS signing-certificate-v2 : lie la signature au certificat (s'il est présent).
    if let (Some(attr), Some(c)) = (attribut(signer, OID_ATTR_SIGNING_CERT_V2)?, cert) {
        let sc = SigningCertificateV2::from_der(&attr.to_der().map_err(illisible)?)
            .map_err(illisible)?;
        let cert_der = c.to_der().map_err(illisible)?;
        let premier = sc
            .certs
            .first()
            .ok_or_else(|| invalide("signing-certificate-v2 vide"))?;
        match premier
            .hash_algorithm
            .as_ref()
            .and_then(|a| condensat(a.oid, &cert_der))
        {
            Some(h) if h.as_slice() == premier.cert_hash.as_bytes() => {}
            Some(_) => {
                return Err(invalide(
                    "signing-certificate-v2 ne désigne pas le certificat du jeton",
                ));
            }
            None => {
                motif_non_verifie.get_or_insert_with(|| {
                    "signing-certificate-v2 calculé avec un condensat non admis (SHA-256 ?)"
                        .to_owned()
                });
            }
        }
    }

    let signature = if let Some(m) = motif_non_verifie {
        SignatureTsa::NonVerifiee(m)
    } else if let Some(c) = cert {
        let alg = signer.signature_algorithm.oid;
        if alg != OID_ECDSA_SHA384 && alg != OID_ECDSA_SHA512 {
            SignatureTsa::NonVerifiee(format!(
                "algorithme de signature {alg} de la TSA non pris en charge par cette version (ECDSA P-384 seulement)"
            ))
        } else {
            let spki = c
                .tbs_certificate()
                .subject_public_key_info()
                .to_der()
                .map_err(illisible)?;
            match VerifyingKey::from_public_key_der(&spki) {
                Err(_) => SignatureTsa::NonVerifiee(
                    "clé de la TSA autre que P-384 : signature non vérifiée".to_owned(),
                ),
                Ok(cle) => {
                    let attrs = signer
                        .signed_attrs
                        .as_ref()
                        .ok_or_else(|| invalide("attributs signés absents"))?
                        .to_der()
                        .map_err(illisible)?;
                    let h = condensat(digest_oid, &attrs)
                        .ok_or_else(|| invalide("condensat des attributs signés"))?;
                    let sig = Signature::from_der(signer.signature.as_bytes())
                        .map_err(|_| invalide("signature ECDSA de la TSA mal formée"))?;
                    cle.verify_prehash(&h, &sig)
                        .map_err(|_| invalide("signature de la TSA invalide"))?;
                    SignatureTsa::Verifiee(if alg == OID_ECDSA_SHA384 {
                        "ECDSA P-384 / SHA-384"
                    } else {
                        "ECDSA P-384 / SHA-512"
                    })
                }
            }
        }
    } else {
        SignatureTsa::NonVerifiee("certificat de la TSA absent du jeton".to_owned())
    };
    let certificat_tsa_fin = cert
        .map(|c| {
            let fin = c.tbs_certificate().validity().not_after.to_unix_duration();
            i64::try_from(fin.as_millis())
                .ok()
                .and_then(|ms| Horodatage::depuis_ms_unix(ms).ok())
                .map(Horodatage::en_rfc3339)
                .ok_or_else(|| invalide("notAfter du certificat de la TSA hors plage"))
        })
        .transpose()?;
    Ok(JetonVerifie {
        date,
        serie,
        politique,
        certificat_tsa_sha512,
        certificat_tsa_fin,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jeton_illisible_refuse() {
        let h = sha512(b"x");
        assert!(matches!(
            verifier_jeton(b"\x30\x00", &h, None),
            Err(ErreurJeton::Illisible(_))
        ));
        assert!(jeton_depuis_reponse(b"").is_err());
    }
}
