//! Format Mercure v1 (spec/mercure-v1.md ; conception : docs/01-conception.md).
//!
//! Un fichier est : T (32) ‖ sel (32) ‖ N emplacements de 1632 octets ‖ corps.
//! N vaut 1, 2, 4 ou 8. Le corps est un flux STREAM ChaCha20-Poly1305 de blocs de
//! 64 Kio qui contient le clair bourré (M ‖ 0x80 ‖ 0…) : aucun octet du fichier n'est
//! hors de l'authentification (T couvre l'en-tête et la taille, les tags AEAD le corps).
//!
//! Tout se fait en mémoire : Mercure vise les petits fichiers.

use crate::alea;
use crate::kemeleon;
use crate::xwing::{self, Identite, TAILLE_PK};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

// § 2.2 — constantes
/// Nombre maximal d'emplacements, donc de destinataires.
pub const N_MAX: usize = 8;
/// Taille d'un emplacement : r (32) ‖ κ' (1536) ‖ W (64).
pub const S: usize = 1632;
/// L'étiquette T occupe les 32 premiers octets, le sel les 32 suivants.
pub const OFF_SEL: usize = 32;
pub const OFF_EMPL: usize = 64;
pub const TB: usize = 65_536;
pub const TC: usize = TB + 16;
const OFF_KAPPA: usize = 32;
const OFF_W: usize = 32 + kemeleon::TAILLE_ENCODEE; // 1568
/// K (32) ‖ N (1) ‖ 15 octets nuls réservés.
const CHARGE_W: usize = 48;
const TAILLE_W: usize = CHARGE_W + 16;

const ET_ENTETE: &[u8] = b"mercure/v1/entete";
const ET_CORPS: &[u8] = b"mercure/v1/corps";
const ET_EMB_XWING: &[u8] = b"mercure/v1/emballage/xwing";
const ET_EMB_MDP: &[u8] = b"mercure/v1/emballage/mdp";

// Argon2id : mêmes paramètres que Janus (RFC 9106, seconde configuration recommandée).
pub const ARGON2_M_KIO: u32 = 65_536;
pub const ARGON2_T: u32 = 3;
pub const ARGON2_P: u32 = 4;

/// Taille de l'en-tête (T, sel, emplacements) pour `n` emplacements.
pub const fn taille_entete(n: usize) -> usize {
    OFF_EMPL + n * S
}

pub enum Destinataires<'a> {
    Cles(&'a [[u8; TAILLE_PK]]),
    MotDePasse(&'a [u8]),
}

pub enum Ouverture<'a> {
    Identites(&'a [Identite]),
    MotDePasse(&'a [u8]),
}

// § 4 — dérivations

fn hkdf(ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut sortie = Zeroizing::new([0u8; 32]);
    let info: Vec<u8> = info.concat();
    Hkdf::<Sha256>::new(None, ikm).expand(&info, &mut sortie[..]).expect("32 octets");
    sortie
}

fn argon2id(mdp: &[u8], sel: &[u8]) -> Zeroizing<[u8; 32]> {
    let params = Params::new(ARGON2_M_KIO, ARGON2_T, ARGON2_P, Some(32)).expect("paramètres");
    let mut sortie = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(mdp, sel, &mut sortie[..])
        .expect("argon2");
    sortie
}

fn cle_emb_mdp(a: &[u8], i: usize) -> Zeroizing<[u8; 32]> {
    hkdf(a, &[ET_EMB_MDP, &[i as u8]])
}

fn cle_emb_xwing(ss: &[u8], i: usize) -> Zeroizing<[u8; 32]> {
    hkdf(ss, &[ET_EMB_XWING, &[i as u8]])
}

/// T = HMAC(HKDF(K, « mercure/v1/entete »), BE64(F) ‖ N ‖ sel ‖ E_0 ‖ … ‖ E_(N−1)).
/// `sel_et_empl` est `fichier[32 .. H(N)]`.
fn mac_entete(k: &[u8; 32], f: u64, n: u8, sel_et_empl: &[u8]) -> [u8; 32] {
    let k_entete = hkdf(k, &[ET_ENTETE]);
    let mut m = <Hmac<Sha256>>::new_from_slice(&k_entete[..]).expect("clé");
    m.update(&f.to_be_bytes());
    m.update(&[n]);
    m.update(sel_et_empl);
    m.finalize().into_bytes().into()
}

/// AEAD(clé, 0¹², K ‖ N ‖ 0¹⁵) → 64 octets.
fn emballer(cle: &[u8; 32], charge: &[u8; CHARGE_W]) -> [u8; TAILLE_W] {
    let mut w = [0u8; TAILLE_W];
    w[..CHARGE_W].copy_from_slice(charge);
    let tag = ChaCha20Poly1305::new(cle.into())
        .encrypt_inout_detached(&[0u8; 12].into(), b"", (&mut w[..CHARGE_W]).into())
        .expect("aead");
    w[CHARGE_W..].copy_from_slice(&tag);
    w
}

fn deballer(cle: &[u8; 32], w: &[u8]) -> Option<Zeroizing<[u8; CHARGE_W]>> {
    let mut c = Zeroizing::new([0u8; CHARGE_W]);
    c.copy_from_slice(&w[..CHARGE_W]);
    let tag = chacha20poly1305::Tag::try_from(&w[CHARGE_W..TAILLE_W]).ok()?;
    ChaCha20Poly1305::new(cle.into()).decrypt_inout_detached(&[0u8; 12].into(), b"", (&mut c[..]).into(), &tag).ok()?;
    Some(c)
}

// § 6 — tailles

/// PADMÉ (Nikitin et al., 2019).
pub fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64; // ⌊log2 L⌋
    let s = 64 - e.leading_zeros() as u64; // ⌊log2 E⌋ + 1
    let masque = (1u64 << (e - s)) - 1;
    (l + masque) & !masque
}

/// Largeur − 1 du « seau » PADMÉ d'une taille alignée `x`.
pub fn masque_seau(x: u64) -> u64 {
    if x < 2 {
        return 0;
    }
    let e = 63 - x.leading_zeros() as u64;
    let s = 64 - e.leading_zeros() as u64;
    (1u64 << (e - s)) - 1
}

/// Nombre de blocs STREAM d'un clair bourré de `p` octets (au moins un).
pub fn nb_blocs(p: u64) -> u64 {
    p.div_ceil(TB as u64).max(1)
}

/// Taille chiffrée d'un clair bourré de `p` octets.
pub fn taille_chiffree(p: u64) -> u64 {
    p + 16 * nb_blocs(p)
}

/// Nombre d'emplacements pour `n` destinataires : la puissance de deux supérieure (1, 2, 4, 8).
pub fn emplacements_pour(n: usize) -> Option<usize> {
    (1..=N_MAX).contains(&n).then(|| n.next_power_of_two())
}

/// Taille minimale d'un fichier de `l` octets de clair avec `n` emplacements :
/// Ref = H(n) + c(l + 1) (le clair bourré a au moins l'octet 0x80 en plus).
pub fn taille_reference(l: u64, n: usize) -> u64 {
    taille_entete(n) as u64 + taille_chiffree(l + 1)
}

/// Bornes [X, X + masque] de la taille du fichier, avec X = PADMÉ(Ref).
pub fn bornes_taille(l: u64, n: usize) -> (u64, u64) {
    let x = padme(taille_reference(l, n));
    (x, x + masque_seau(x))
}

/// Longueur du clair bourré pour un corps de `corps` octets, ou `None` si ce corps
/// n'est pas canonique : il faut des blocs pleins (64 Kio + 16), sauf le dernier qui
/// contient au moins un octet de clair (donc au moins 17 octets).
pub fn longueur_bourree(corps: u64) -> Option<u64> {
    if corps == 0 {
        return None;
    }
    let n = corps.div_ceil(TC as u64);
    let dernier = corps - (n - 1) * TC as u64;
    (dernier >= 17).then(|| corps - 16 * n)
}

/// F uniforme dans le seau PADMÉ de Ref, restreint aux tailles canoniques (spec § 6.2).
pub fn tirer_taille(l: u64, n: usize) -> u64 {
    let (x, fmax) = bornes_taille(l, n);
    loop {
        let f = x + alea::uniforme_u64_jusqua(fmax - x);
        if longueur_bourree(f - taille_entete(n) as u64).is_some() {
            return f;
        }
    }
}

// ───────────────────────────────── erreurs ─────────────────────────────────

/// L'unique erreur d'ouverture : elle ne dit jamais pourquoi.
#[derive(Debug, PartialEq, Eq)]
pub struct ImpossibleDeDechiffrer;

impl std::fmt::Display for ImpossibleDeDechiffrer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("impossible de déchiffrer")
    }
}
impl std::error::Error for ImpossibleDeDechiffrer {}

#[derive(Debug, PartialEq, Eq)]
pub enum ErreurChiffrement {
    AucunDestinataire,
    /// Plus de 8 destinataires.
    TropDeDestinataires,
    ClePubliqueInvalide,
    /// La même clé publique deux fois.
    MemeCle,
}

impl std::fmt::Display for ErreurChiffrement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AucunDestinataire => f.write_str("aucun destinataire"),
            Self::TropDeDestinataires => {
                f.write_str("plus de 8 destinataires (Mercure en accepte 8 au plus ; pour davantage, utilise Janus)")
            }
            Self::ClePubliqueInvalide => f.write_str("clé publique invalide"),
            Self::MemeCle => f.write_str("une même clé publique ne doit apparaître qu'une fois"),
        }
    }
}
impl std::error::Error for ErreurChiffrement {}

// ─────────────────────────── corps (STREAM) ───────────────────────────

fn nonce_bloc(j: u64, dernier: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&j.to_be_bytes());
    n[11] = dernier as u8;
    n
}

fn aead_corps(k: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new((&*hkdf(k, &[ET_CORPS])).into())
}

// ─────────────────────────────── chiffrer ───────────────────────────────

/// Chiffre `clair` pour les destinataires donnés. Le résultat a la taille F tirée
/// dans le seau PADMÉ (spec § 6).
pub fn chiffrer(clair: &[u8], dest: Destinataires) -> Result<Vec<u8>, ErreurChiffrement> {
    let nb_dest = match &dest {
        Destinataires::MotDePasse(_) => 1,
        Destinataires::Cles(c) => {
            if c.is_empty() {
                return Err(ErreurChiffrement::AucunDestinataire);
            }
            if c.iter().enumerate().any(|(n, k)| c[n + 1..].contains(k)) {
                return Err(ErreurChiffrement::MemeCle);
            }
            c.len()
        }
    };
    let n = emplacements_pour(nb_dest).ok_or(ErreurChiffrement::TropDeDestinataires)?;
    if let Destinataires::Cles(pks) = &dest
        && pks.iter().any(|pk| !xwing::cle_publique_valide(pk))
    {
        return Err(ErreurChiffrement::ClePubliqueInvalide);
    }
    let l = clair.len() as u64;
    let f = tirer_taille(l, n);
    let h = taille_entete(n);
    let p = longueur_bourree(f - h as u64).expect("taille canonique") as usize;
    debug_assert!(p > clair.len());

    // En-tête : tout est d'abord de l'aléa (T, sel, emplacements inutilisés).
    let mut fichier = vec![0u8; f as usize];
    alea::remplir(&mut fichier[..h]);
    let sel = fichier[OFF_SEL..OFF_EMPL].to_vec();

    let k = Zeroizing::new(alea::octets::<32>());
    let mut charge = Zeroizing::new([0u8; CHARGE_W]);
    charge[..32].copy_from_slice(&k[..]);
    charge[32] = n as u8;

    // Positions des destinataires : permutation uniforme des N emplacements.
    let mut positions: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        positions.swap(i, alea::uniforme_u32(i as u32 + 1) as usize);
    }
    match dest {
        Destinataires::MotDePasse(mdp) => {
            let i = positions[0];
            let a = argon2id(mdp, &sel);
            let e = &mut fichier[OFF_EMPL + i * S..OFF_EMPL + (i + 1) * S];
            e[OFF_W..].copy_from_slice(&emballer(&cle_emb_mdp(&a[..], i), &charge));
        }
        Destinataires::Cles(pks) => {
            for (pk, &i) in pks.iter().zip(&positions) {
                let (ss, r, kappa) = xwing::encapsuler_cache(pk).ok_or(ErreurChiffrement::ClePubliqueInvalide)?;
                let e = &mut fichier[OFF_EMPL + i * S..OFF_EMPL + (i + 1) * S];
                e[..32].copy_from_slice(&r);
                e[OFF_KAPPA..OFF_W].copy_from_slice(&kappa);
                e[OFF_W..].copy_from_slice(&emballer(&cle_emb_xwing(&ss[..], i), &charge));
            }
        }
    }
    let t = mac_entete(&k, f, n as u8, &fichier[OFF_SEL..h]);
    fichier[..32].copy_from_slice(&t);

    // Corps : clair bourré M ‖ 0x80 ‖ 0…, chiffré par STREAM.
    let mut bourre = Zeroizing::new(vec![0u8; p]);
    bourre[..clair.len()].copy_from_slice(clair);
    bourre[clair.len()] = 0x80;
    let aead = aead_corps(&k);
    let nblocs = nb_blocs(p as u64);
    let mut pos = h;
    for j in 0..nblocs as usize {
        let bloc = &bourre[j * TB..((j + 1) * TB).min(p)];
        let sortie = &mut fichier[pos..pos + bloc.len() + 16];
        let (donnees, etiquette) = sortie.split_at_mut(bloc.len());
        donnees.copy_from_slice(bloc);
        let tag = aead
            .encrypt_inout_detached(&nonce_bloc(j as u64, j as u64 == nblocs - 1).into(), b"", donnees.into())
            .expect("aead");
        etiquette.copy_from_slice(&tag);
        pos += bloc.len() + 16;
    }
    debug_assert_eq!(pos as u64, f);
    Ok(fichier)
}

// ────────────────────────────── déchiffrer ──────────────────────────────

/// Emplacement i lu dans le fichier, complété par des zéros si le fichier est trop
/// court : les 8 positions possibles sont toujours essayées (travail constant).
fn emplacement(f: &[u8], i: usize) -> [u8; S] {
    let mut e = [0u8; S];
    let debut = OFF_EMPL + i * S;
    if debut < f.len() {
        let fin = (debut + S).min(f.len());
        e[..fin - debut].copy_from_slice(&f[debut..fin]);
    }
    e
}

/// Une tentative : ouvre W avec `cle`, puis vérifie T. Renvoie (K, N) si tout est valide.
/// Le même travail est fait que la tentative réussisse ou non : une MAC sur un en-tête
/// de la taille maximale quand W ne s'ouvre pas, sur l'en-tête annoncé sinon.
fn tentative(f: &[u8], i: usize, e: &[u8; S], cle: &[u8; 32]) -> Option<(Zeroizing<[u8; 32]>, usize)> {
    let charge = deballer(cle, &e[OFF_W..]);
    let ouvert = Choice::from(charge.is_some() as u8);
    let charge = charge.unwrap_or_else(|| Zeroizing::new([0u8; CHARGE_W]));
    let n = charge[32] as usize;
    let reserve_nul = charge[33..].iter().fold(0u8, |a, b| a | b) == 0;
    let n_ok = matches!(n, 1 | 2 | 4 | 8) && i < n && reserve_nul;
    let valide_w = ouvert & Choice::from(n_ok as u8);
    let n_mac = if bool::from(valide_w) { n } else { N_MAX };
    let h = taille_entete(n_mac);
    let h_ok = Choice::from((h + 17 <= f.len()) as u8);
    let fin = h.min(f.len());
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&charge[..32]);
    let t = mac_entete(&k, f.len() as u64, n_mac as u8, &f[OFF_SEL.min(fin)..fin]);
    let t_ok = t.ct_eq(&f[..32]);
    bool::from(valide_w & h_ok & t_ok).then_some((k, n))
}

/// Ouvre un fichier Mercure. Toujours les 8 positions, toujours tout le travail,
/// et une seule erreur.
pub fn dechiffrer(fichier: &[u8], ouv: Ouverture) -> Result<Zeroizing<Vec<u8>>, ImpossibleDeDechiffrer> {
    if fichier.len() < taille_entete(1) + 17 {
        return Err(ImpossibleDeDechiffrer);
    }
    let sel = &fichier[OFF_SEL..OFF_EMPL];
    let mut candidats: Vec<(Zeroizing<[u8; 32]>, usize)> = Vec::new();
    match ouv {
        Ouverture::MotDePasse(mdp) => {
            let a = argon2id(mdp, sel);
            for i in 0..N_MAX {
                let e = emplacement(fichier, i);
                candidats.extend(tentative(fichier, i, &e, &cle_emb_mdp(&a[..], i)));
            }
        }
        Ouverture::Identites(ids) => {
            for i in 0..N_MAX {
                let e = emplacement(fichier, i);
                let r: [u8; 32] = e[..32].try_into().expect("32 octets");
                for id in ids {
                    let ss = id.decapsuler_cache(&r, &e[OFF_KAPPA..OFF_W]);
                    candidats.extend(tentative(fichier, i, &e, &cle_emb_xwing(&ss[..], i)));
                }
            }
        }
    }
    let (k, n) = candidats.first().ok_or(ImpossibleDeDechiffrer)?;
    // T lie K : deux (K, N) différents valides seraient une collision de HMAC.
    if candidats.iter().any(|(k2, n2)| !bool::from(k[..].ct_eq(&k2[..])) || n != n2) {
        return Err(ImpossibleDeDechiffrer);
    }
    ouvrir_corps(fichier, k, *n)
}

fn ouvrir_corps(fichier: &[u8], k: &[u8; 32], n: usize) -> Result<Zeroizing<Vec<u8>>, ImpossibleDeDechiffrer> {
    let corps = &fichier[taille_entete(n)..];
    let p = longueur_bourree(corps.len() as u64).ok_or(ImpossibleDeDechiffrer)? as usize;
    let aead = aead_corps(k);
    let nblocs = corps.len().div_ceil(TC);
    let mut clair = Zeroizing::new(Vec::with_capacity(p));
    for (j, bloc) in corps.chunks(TC).enumerate() {
        let m = bloc.len() - 16;
        let debut = clair.len();
        clair.extend_from_slice(&bloc[..m]);
        let tag = chacha20poly1305::Tag::try_from(&bloc[m..]).map_err(|_| ImpossibleDeDechiffrer)?;
        aead.decrypt_inout_detached(
            &nonce_bloc(j as u64, j == nblocs - 1).into(),
            b"",
            (&mut clair[debut..]).into(),
            &tag,
        )
        .map_err(|_| ImpossibleDeDechiffrer)?;
    }
    // Débourrage : on retire les zéros de fin, puis l'octet 0x80 (tout est authentifié).
    let fin = clair.iter().rposition(|&b| b != 0).ok_or(ImpossibleDeDechiffrer)?;
    if clair[fin] != 0x80 {
        return Err(ImpossibleDeDechiffrer);
    }
    clair.truncate(fin);
    Ok(clair)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clair(n: usize) -> Vec<u8> {
        (0..n).map(|k| (31 * k + 7) as u8).collect()
    }

    #[test]
    fn aller_retour_une_cle() {
        let id = Identite::generer();
        for n in [0usize, 1, 100, 65_535, 65_536, 65_537] {
            let m = clair(n);
            let f = chiffrer(&m, Destinataires::Cles(&[*id.cle_publique()])).unwrap();
            let (x, fmax) = bornes_taille(n as u64, 1);
            assert!((x..=fmax).contains(&(f.len() as u64)), "n = {n}");
            let o = dechiffrer(&f, Ouverture::Identites(std::slice::from_ref(&id))).unwrap();
            assert_eq!(&*o, &m[..], "n = {n}");
        }
    }

    #[test]
    fn corps_canoniques() {
        assert_eq!(longueur_bourree(0), None);
        assert_eq!(longueur_bourree(16), None);
        assert_eq!(longueur_bourree(17), Some(1));
        assert_eq!(longueur_bourree(TC as u64), Some(TB as u64));
        assert_eq!(longueur_bourree(TC as u64 + 16), None);
        assert_eq!(longueur_bourree(TC as u64 + 17), Some(TB as u64 + 1));
    }

    #[test]
    fn emplacements() {
        assert_eq!(emplacements_pour(0), None);
        assert_eq!(
            (1..=8).map(|n| emplacements_pour(n).unwrap()).collect::<Vec<_>>(),
            [1, 2, 4, 4, 8, 8, 8, 8]
        );
        assert_eq!(emplacements_pour(9), None);
    }
}
