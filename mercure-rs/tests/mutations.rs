//! Fuzzing par mutations (Rust stable, sans cargo-fuzz).
//!
//! Mercure authentifie TOUS les octets du fichier (T pour l'en-tête et la taille, les
//! tags AEAD pour le corps, bourrage compris). On exige donc :
//! - aucune panique, aucun débordement ;
//! - toute mutation qui change le fichier est refusée, sans exception, avec la
//!   même erreur « impossible de déchiffrer ». Pas de « tolérance » comme dans Janus,
//!   où la réserve et les étiquettes des autres visages ne sont pas authentifiées.
//!
//! Nombre d'itérations : variable MERCURE_FUZZ_ITER (2000 par défaut, par fichier à clé).
//!   MERCURE_FUZZ_ITER=100000 cargo test --release --test mutations -- --nocapture

use mercure::alea;
use mercure::format::{self, Destinataires, Ouverture, S, TB, taille_entete};
use mercure::xwing::Identite;
use std::panic::{AssertUnwindSafe, catch_unwind};

fn hasard(borne: usize) -> usize {
    alea::uniforme_u64_jusqua(borne.saturating_sub(1) as u64) as usize
}

fn octets_aleatoires(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    alea::remplir(&mut v);
    v
}

fn iterations() -> usize {
    std::env::var("MERCURE_FUZZ_ITER").ok().and_then(|v| v.parse().ok()).unwrap_or(2000)
}

/// Applique une mutation aléatoire et la décrit.
fn muter(f: &[u8], autre: &[u8]) -> (Vec<u8>, String) {
    let mut g = f.to_vec();
    let n = g.len();
    let desc = match hasard(12) {
        0 => {
            let p = hasard(n);
            g[p] ^= 1 << hasard(8);
            format!("bit inversé à {p}")
        }
        1 => {
            let p = hasard(taille_entete(1).min(n));
            g[p] = alea::octets::<1>()[0];
            format!("octet d'en-tête {p} remplacé")
        }
        2 => {
            let p = hasard(n);
            let k = 1 + hasard(64);
            for x in g.iter_mut().skip(p).take(k) {
                *x ^= 0xff;
            }
            format!("{k} octets inversés à {p}")
        }
        3 => {
            let p = hasard(n + 1);
            let k = 1 + hasard(100);
            g.splice(p..p, octets_aleatoires(k));
            format!("{k} octets insérés à {p}")
        }
        4 => {
            let p = hasard(n);
            let k = 1 + hasard(100).min(n - p - 1);
            g.drain(p..(p + k).min(n));
            format!("{k} octets supprimés à {p}")
        }
        5 => {
            let k = 1 + hasard(n);
            g.truncate(n - k);
            format!("tronqué de {k}")
        }
        6 => {
            g.extend(octets_aleatoires(1 + hasard(200)));
            "octets ajoutés à la fin".to_string()
        }
        7 => {
            // Greffe d'une zone d'un autre fichier valide.
            let p = hasard(n.min(autre.len()));
            let k = 1 + hasard(300).min(n.min(autre.len()) - p - 1);
            g[p..p + k].copy_from_slice(&autre[p..p + k]);
            format!("{k} octets greffés à {p}")
        }
        8 => {
            // Permutation de deux emplacements (ou de deux zones de 1632 octets).
            let (a, b) = (hasard(n / S.max(1)), hasard(n / S.max(1)));
            if a != b {
                for i in 0..S {
                    g.swap(a * S + i, b * S + i);
                }
            }
            format!("zones {a} et {b} échangées")
        }
        9 => {
            let p = hasard(n);
            let k = 1 + hasard(500).min(n - p - 1);
            for x in &mut g[p..p + k] {
                *x = 0;
            }
            format!("{k} octets mis à zéro à {p}")
        }
        10 => {
            // Bits de poids fort du représentant Elligator (ignorés par le décodage : la
            // malléabilité de l'encodage, qui doit être attrapée par T).
            let n_empl = (n.min(taille_entete(8)) - 64) / S;
            let e = hasard(n_empl.max(1));
            let p = 64 + e * S + 31;
            g[p] ^= 0xc0 & (1 << (6 + hasard(2)));
            format!("bit haut du représentant de l'emplacement {e}")
        }
        _ => {
            // Duplication d'une zone à un autre endroit, même taille.
            let k = 1 + hasard(200).min(n - 2);
            let (a, b) = (hasard(n - k + 1), hasard(n - k + 1));
            let zone = g[a..a + k].to_vec();
            g[b..b + k].copy_from_slice(&zone);
            format!("{k} octets copiés de {a} vers {b}")
        }
    };
    (g, desc)
}

fn fuzzer(original: &[u8], autre: &[u8], ouvrir: &dyn Fn(&[u8]) -> bool, iter: usize, nom: &str) {
    let mut refus = 0usize;
    for i in 0..iter {
        let (g, desc) = muter(original, autre);
        if g == original {
            continue; // mutation sans effet (octets identiques)
        }
        let r = catch_unwind(AssertUnwindSafe(|| ouvrir(&g)));
        match r {
            Err(_) => panic!("{nom} : panique sur la mutation {i} ({desc})"),
            Ok(true) => panic!("{nom} : une mutation a été acceptée : {desc}"),
            Ok(false) => refus += 1,
        }
    }
    println!("{nom} : {refus} mutations, toutes refusées");
}

#[test]
fn toute_mutation_est_refusee_fichiers_a_cle() {
    let ids: Vec<Identite> = (0..8).map(|i| Identite::depuis_graine(&[i + 1; 32])).collect();
    let iter = iterations();
    for (n_dest, taille) in [(1usize, 100usize), (2, 0), (3, 500), (8, 40), (1, TB + 5)] {
        let pks: Vec<_> = ids[..n_dest].iter().map(|i| *i.cle_publique()).collect();
        let m: Vec<u8> = (0..taille).map(|k| (k * 7) as u8).collect();
        let f = format::chiffrer(&m, Destinataires::Cles(&pks)).unwrap();
        let g = format::chiffrer(&m, Destinataires::Cles(&pks)).unwrap();
        let ouvrir = |x: &[u8]| format::dechiffrer(x, Ouverture::Identites(&ids[n_dest - 1..n_dest])).is_ok();
        assert!(ouvrir(&f));
        // On ouvre avec le dernier destinataire seul (le moins favorisé : il peut être en dernière position).
        let n = if taille > TB { iter / 5 } else { iter };
        fuzzer(&f, &g, &ouvrir, n, &format!("{n_dest} destinataire(s), {taille} octets"));
    }
}

/// Exhaustif sur un petit fichier : un bit inversé à CHAQUE position, puis chaque octet
/// remplacé par son complément. Aucun ne doit s'ouvrir.
#[test]
fn chaque_position_est_authentifiee() {
    let ids: Vec<Identite> = (0..2).map(|i| Identite::depuis_graine(&[i + 1; 32])).collect();
    let pks: Vec<_> = ids.iter().map(|i| *i.cle_publique()).collect();
    let f = format::chiffrer(b"un petit secret", Destinataires::Cles(&pks)).unwrap();
    assert!(format::dechiffrer(&f, Ouverture::Identites(&ids[1..])).is_ok());
    for p in 0..f.len() {
        let mut g = f.clone();
        g[p] ^= 1 << (p % 8);
        assert!(format::dechiffrer(&g, Ouverture::Identites(&ids[1..])).is_err(), "bit {} de l'octet {p}", p % 8);
        let mut g = f.clone();
        g[p] = !g[p];
        assert!(format::dechiffrer(&g, Ouverture::Identites(&ids)).is_err(), "octet {p} complémenté");
    }
    println!("{} positions, 2 mutations chacune, toutes refusées", f.len());
}

#[test]
fn toute_mutation_est_refusee_fichier_a_mot_de_passe() {
    // Argon2id (64 Mio) à chaque ouverture : peu d'itérations.
    let f = format::chiffrer(b"mot de passe", Destinataires::MotDePasse(b"mercure")).unwrap();
    let g = format::chiffrer(b"mot de passe", Destinataires::MotDePasse(b"mercure")).unwrap();
    let ouvrir = |x: &[u8]| format::dechiffrer(x, Ouverture::MotDePasse(b"mercure")).is_ok();
    assert!(ouvrir(&f));
    fuzzer(&f, &g, &ouvrir, (iterations() / 20).max(50), "mot de passe");
}
