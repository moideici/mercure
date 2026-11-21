//! Allers-retours, refus, tailles et compatibilité des identités avec Janus.

use mercure::cles;
use mercure::format::{self, Destinataires, ErreurChiffrement, Ouverture, TB};
use mercure::xwing::Identite;
use sha2::{Digest, Sha256};

fn clair(n: usize) -> Vec<u8> {
    (0..n).map(|k| (31 * k + 7) as u8).collect()
}

fn ids(n: usize) -> Vec<Identite> {
    (0..n).map(|i| Identite::depuis_graine(&[i as u8 + 1; 32])).collect()
}

fn pks(ids: &[Identite]) -> Vec<[u8; mercure::xwing::TAILLE_PK]> {
    ids.iter().map(|i| *i.cle_publique()).collect()
}

#[test]
fn aller_retour_toutes_les_longueurs() {
    let id = ids(1);
    for n in [0usize, 1, 65_535, 65_536, 65_537, 1 << 20] {
        let m = clair(n);
        let f = format::chiffrer(&m, Destinataires::Cles(&pks(&id))).unwrap();
        let (x, fmax) = format::bornes_taille(n as u64, 1);
        assert!((x..=fmax).contains(&(f.len() as u64)), "n = {n} : taille {}", f.len());
        let o = format::dechiffrer(&f, Ouverture::Identites(&id)).unwrap();
        assert_eq!(&*o, &m[..], "n = {n}");
    }
}

#[test]
fn de_un_a_huit_destinataires_chacun_ouvre() {
    for n in 1..=8usize {
        let id = ids(n);
        let m = clair(300 + n);
        let f = format::chiffrer(&m, Destinataires::Cles(&pks(&id))).unwrap();
        let slots = n.next_power_of_two();
        let (x, fmax) = format::bornes_taille(m.len() as u64, slots);
        assert!((x..=fmax).contains(&(f.len() as u64)), "{n} destinataires : taille {}", f.len());
        for (i, ident) in id.iter().enumerate() {
            let o = format::dechiffrer(&f, Ouverture::Identites(std::slice::from_ref(ident))).unwrap();
            assert_eq!(&*o, &m[..], "{n} destinataires, le n° {i}");
        }
        // Tous ensemble, ou avec un étranger : aucune confusion.
        let o = format::dechiffrer(&f, Ouverture::Identites(&id)).unwrap();
        assert_eq!(&*o, &m[..]);
        let mut avec_etranger = vec![Identite::depuis_graine(&[0xEE; 32])];
        avec_etranger.extend(ids(n));
        assert_eq!(&*format::dechiffrer(&f, Ouverture::Identites(&avec_etranger)).unwrap(), &m[..]);
        let etranger = [Identite::depuis_graine(&[0xEE; 32])];
        assert!(format::dechiffrer(&f, Ouverture::Identites(&etranger)).is_err());
    }
}

#[test]
fn le_nombre_d_emplacements_est_une_puissance_de_deux() {
    // La taille minimale du fichier dépend de N (1, 2, 4 ou 8 emplacements) et de lui seul.
    for (n, slots) in [(1usize, 1usize), (2, 2), (3, 4), (4, 4), (5, 8), (8, 8)] {
        let id = ids(n);
        let f = format::chiffrer(&[], Destinataires::Cles(&pks(&id))).unwrap();
        let (x, fmax) = format::bornes_taille(0, slots);
        assert!((x..=fmax).contains(&(f.len() as u64)), "{n} destinataires");
        assert!(f.len() >= format::taille_entete(slots) + 17);
    }
}

#[test]
fn mot_de_passe() {
    for n in [0usize, 13, 65_537] {
        let m = clair(n);
        let f = format::chiffrer(&m, Destinataires::MotDePasse(b"correct cheval")).unwrap();
        // Même taille qu'un fichier à une clé : le mode ne se voit pas.
        let (x, fmax) = format::bornes_taille(n as u64, 1);
        assert!((x..=fmax).contains(&(f.len() as u64)));
        let o = format::dechiffrer(&f, Ouverture::MotDePasse(b"correct cheval")).unwrap();
        assert_eq!(&*o, &m[..]);
        assert!(format::dechiffrer(&f, Ouverture::MotDePasse(b"correct chevaL")).is_err());
        assert!(format::dechiffrer(&f, Ouverture::MotDePasse(b"")).is_err());
        let etranger = [Identite::depuis_graine(&[0xEE; 32])];
        assert!(format::dechiffrer(&f, Ouverture::Identites(&etranger)).is_err());
    }
}

#[test]
fn un_mot_de_passe_n_ouvre_pas_un_fichier_a_cle_et_inversement() {
    let id = ids(1);
    let f = format::chiffrer(b"secret", Destinataires::Cles(&pks(&id))).unwrap();
    assert!(format::dechiffrer(&f, Ouverture::MotDePasse(b"mercure")).is_err());
    let g = format::chiffrer(b"secret", Destinataires::MotDePasse(b"mercure")).unwrap();
    assert!(format::dechiffrer(&g, Ouverture::Identites(&id)).is_err());
}

#[test]
fn refus_de_chiffrement() {
    let id = ids(9);
    assert_eq!(format::chiffrer(b"x", Destinataires::Cles(&[])).unwrap_err(), ErreurChiffrement::AucunDestinataire);
    assert_eq!(
        format::chiffrer(b"x", Destinataires::Cles(&pks(&id))).unwrap_err(),
        ErreurChiffrement::TropDeDestinataires
    );
    let mut deux = pks(&id[..2]);
    deux[1] = deux[0];
    assert_eq!(format::chiffrer(b"x", Destinataires::Cles(&deux)).unwrap_err(), ErreurChiffrement::MemeCle);
    let mut mauvaise = pks(&id[..1]);
    mauvaise[0][1215] |= 0x80;
    assert_eq!(
        format::chiffrer(b"x", Destinataires::Cles(&mauvaise)).unwrap_err(),
        ErreurChiffrement::ClePubliqueInvalide
    );
}

#[test]
fn fichiers_tronques_ou_allonges_refuses() {
    let id = ids(1);
    let m = clair(3000);
    let f = format::chiffrer(&m, Destinataires::Cles(&pks(&id))).unwrap();
    let ouvre = |g: &[u8]| format::dechiffrer(g, Ouverture::Identites(&id)).is_ok();
    assert!(ouvre(&f));
    // Toutes les troncatures de la fin, de plus en plus profondes, puis un échantillon dans l'en-tête.
    for k in 1..=40 {
        assert!(!ouvre(&f[..f.len() - k]), "troncature de {k} octets");
    }
    for k in (40..f.len()).step_by(97) {
        assert!(!ouvre(&f[..f.len() - k]), "troncature de {k} octets");
    }
    for n in [0usize, 1, 31, 32, 63, 64, 100, 1695, 1696, 1700, 1712] {
        assert!(!ouvre(&f[..n.min(f.len())]), "préfixe de {n} octets");
    }
    // Un octet ajouté, de n'importe quelle valeur.
    for b in [0u8, 1, 0x80, 0xff] {
        let mut g = f.clone();
        g.push(b);
        assert!(!ouvre(&g), "octet {b} ajouté");
    }
    // Retrait du dernier bloc d'un fichier à deux blocs (la troncature classique d'un flux).
    let m2 = clair(TB + 10);
    let f2 = format::chiffrer(&m2, Destinataires::Cles(&pks(&id))).unwrap();
    assert!(format::dechiffrer(&f2, Ouverture::Identites(&id)).is_ok());
    let h = format::taille_entete(1);
    let premier_bloc_seul: Vec<u8> = f2[..h + format::TC].to_vec();
    assert!(!ouvre(&premier_bloc_seul));
}

#[test]
fn la_taille_suit_le_seau_et_varie() {
    // Deux chiffrements du même clair : tailles dans le seau, rarement égales.
    let id = ids(1);
    let (x, fmax) = format::bornes_taille(500, 1);
    let mut vues = std::collections::HashSet::new();
    for _ in 0..60 {
        let f = format::chiffrer(&clair(500), Destinataires::Cles(&pks(&id))).unwrap();
        assert!((x..=fmax).contains(&(f.len() as u64)));
        vues.insert(f.len());
    }
    assert!(vues.len() > 10, "{} tailles distinctes sur 60", vues.len());
    assert!(*vues.iter().min().unwrap() as u64 >= x);
}

#[test]
fn deux_chiffrements_du_meme_clair_different_partout() {
    let id = ids(1);
    let a = format::chiffrer(b"meme clair", Destinataires::Cles(&pks(&id))).unwrap();
    let b = format::chiffrer(b"meme clair", Destinataires::Cles(&pks(&id))).unwrap();
    assert_ne!(a, b);
    assert_ne!(a[..32], b[..32]);
}

/// Les clés sont celles de Janus : une identité écrite par Janus (vecteur de
/// janus-rs/vecteurs/cles.json, graine = 32 octets valant 0x01) sert telle quelle.
#[test]
fn une_identite_janus_ouvre_un_fichier_mercure() {
    let texte_janus = "JANUS-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQS38RLVN";
    let id = cles::secrete_depuis_texte(texte_janus).expect("identité Janus lisible par Mercure");
    // Même graine, même paire de clés que Janus (SHA-256 de la clé publique du manifeste de Janus).
    assert_eq!(id.graine(), &[1u8; 32]);
    assert_eq!(
        hex::encode(Sha256::digest(id.cle_publique())),
        "f37b99b2db732a7df55f61fa442606133b1aeea462df9f8225fb5c82674523db"
    );
    // Réécrite par Mercure, la même identité redonne exactement la chaîne de Janus.
    assert_eq!(&*cles::secrete_vers_texte(&id), texte_janus);
    let pk_txt = cles::publique_vers_texte(id.cle_publique());
    assert!(pk_txt.starts_with("janus1"));
    // Chiffrement avec la clé publique « janus1… », ouverture avec l'identité « JANUS-SECRET-KEY-1… ».
    let pk = cles::publique_depuis_texte(&pk_txt).unwrap();
    let m = clair(1234);
    let f = format::chiffrer(&m, Destinataires::Cles(&[pk])).unwrap();
    let o = format::dechiffrer(&f, Ouverture::Identites(std::slice::from_ref(&id))).unwrap();
    assert_eq!(&*o, &m[..]);
}

/// Un fichier Janus ne s'ouvre pas avec Mercure, même avec la bonne identité ou le
/// bon mot de passe (étiquettes de domaine propres). L'échantillon est le vecteur
/// `une-cle.janus` de Janus (clair de 13 octets, destinataire de graine 0x01) ;
/// `mot-de-passe.janus` a le mot de passe « janus ».
#[test]
fn un_fichier_janus_ne_s_ouvre_pas_avec_mercure() {
    let dossier = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/echantillons");
    let id = [Identite::depuis_graine(&[1u8; 32])];
    let f = std::fs::read(dossier.join("janus-une-cle.janus")).unwrap();
    assert_eq!(f.len(), 94_062);
    assert!(format::dechiffrer(&f, Ouverture::Identites(&id)).is_err());
    let g = std::fs::read(dossier.join("janus-mot-de-passe.janus")).unwrap();
    assert!(format::dechiffrer(&g, Ouverture::MotDePasse(b"janus")).is_err());
}
