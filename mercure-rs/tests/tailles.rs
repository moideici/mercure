//! Tailles mesurées : le surcoût de Mercure, à comparer à age et à Janus
//! (janus/docs/10-evaluation.md, § 1.1).
//!
//!   cargo test --release --test tailles -- --nocapture

use mercure::format::{self, Destinataires, Ouverture};
use mercure::xwing::Identite;

const AGE: [(&str, usize, i64); 5] = [
    ("0 o", 0, 200),
    ("100 o", 100, 200),
    ("10 Kio", 10 * 1024, 200),
    ("1 Mio", 1 << 20, 440),
    ("100 Mio", 100 << 20, 25_784),
];

fn pct(sur: i64, clair: usize) -> String {
    if clair == 0 { String::new() } else { format!(" ({:.2} %)", 100.0 * sur as f64 / clair as f64) }
}

#[test]
fn tableau_du_surcout() {
    let ids: Vec<Identite> = (0..8).map(|i| Identite::depuis_graine(&[i + 1; 32])).collect();
    let pks: Vec<_> = ids.iter().map(|i| *i.cle_publique()).collect();
    println!("| Clair | age (1 clé) | Mercure, 1 clé | Mercure, mot de passe | Mercure, 2 clés | Mercure, 4 clés | Mercure, 8 clés |");
    println!("|---|---|---|---|---|---|---|");
    for (nom, n, age) in AGE {
        let clair = vec![0x42u8; n];
        let mut cases = Vec::new();
        let mut bornes = Vec::new();
        for dest in [Some(1usize), None, Some(2), Some(4), Some(8)] {
            let (f, slots) = match dest {
                Some(k) => (format::chiffrer(&clair, Destinataires::Cles(&pks[..k])).unwrap(), k),
                None => (format::chiffrer(&clair, Destinataires::MotDePasse(b"mercure")).unwrap(), 1),
            };
            let (x, fmax) = format::bornes_taille(n as u64, slots);
            assert!((x..=fmax).contains(&(f.len() as u64)));
            let sur = f.len() as i64 - n as i64;
            cases.push(format!("+{sur}{}", pct(sur, n)));
            bornes.push((x as i64 - n as i64, fmax as i64 - n as i64));
        }
        println!("| {nom} | +{age}{} | {} |", pct(age, n), cases.join(" | "));
        println!("|   plage possible | | {} |", bornes.iter().map(|(a, b)| format!("+{a} à +{b}")).collect::<Vec<_>>().join(" | "));
        // Garde-fou : le surcoût d'un petit fichier reste de l'ordre de 2 Ko (1,7 Ko d'en-tête, puis au plus 1/16 de bourrage PADMÉ) (contre 92 Ko pour Janus).
        if n <= 10 * 1024 {
            assert!(bornes[0].1 < 2600, "{nom} : surcoût trop grand");
        }
    }
}

#[test]
fn aller_retour_100_mio() {
    let id = [Identite::depuis_graine(&[1; 32])];
    let clair: Vec<u8> = (0..100usize << 20).map(|k| (k * 31 + 7) as u8).collect();
    let f = format::chiffrer(&clair, Destinataires::Cles(&[*id[0].cle_publique()])).unwrap();
    let o = format::dechiffrer(&f, Ouverture::Identites(&id)).unwrap();
    assert!(*o == clair);
}
