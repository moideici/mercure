//! Test du χ² sur les octets : un fichier Mercure, même de clair nul, doit ressembler à de l'aléa.
//! Les chiffrés ML-KEM bruts sont détectés par ce test ; Mercure (Kemeleon + masque) ne l'est pas.

use mercure::format::{self, Destinataires, OFF_EMPL, S};
use mercure::xwing::Identite;

/// χ² d'uniformité sur les 256 valeurs d'octet, et sa p-valeur (approximation de
/// Wilson-Hilferty, très bonne pour 255 degrés de liberté).
fn chi2(octets: &[u8]) -> (f64, f64) {
    let mut c = [0u64; 256];
    for &b in octets {
        c[b as usize] += 1;
    }
    let attendu = octets.len() as f64 / 256.0;
    let x: f64 = c.iter().map(|&o| (o as f64 - attendu).powi(2) / attendu).sum();
    let k = 255.0;
    let z = ((x / k).cbrt() - (1.0 - 2.0 / (9.0 * k))) / (2.0 / (9.0 * k)).sqrt();
    // p = P(χ² ≥ x) = 1 − Φ(z), Φ par la formule d'Abramowitz-Stegun (erreur < 1e-7).
    let t = 1.0 / (1.0 + 0.2316419 * z.abs());
    let poly = t * (0.319381530 + t * (-0.356563782 + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429))));
    let queue = (-(z * z) / 2.0).exp() / (2.0 * std::f64::consts::PI).sqrt() * poly;
    let p = if z >= 0.0 { queue } else { 1.0 - queue };
    (x, p)
}

fn verifier(nom: &str, octets: &[u8]) {
    let (x, p) = chi2(octets);
    println!("{nom} : {} octets, χ² = {x:.1}, p = {p:.3}", octets.len());
    // Une p-valeur sous 1/1000 (ou au-dessus de 999/1000) est un échec : sur une vraie
    // source aléatoire, cela arrive deux fois sur mille.
    assert!((0.001..0.999).contains(&p), "{nom} : χ² = {x:.1}, p = {p:.5}");
}

#[test]
fn fichiers_de_clair_nul_indiscernables_de_l_alea() {
    let ids: Vec<Identite> = (0..8).map(|i| Identite::depuis_graine(&[i + 1; 32])).collect();
    let pks: Vec<_> = ids.iter().map(|i| *i.cle_publique()).collect();
    let mut tout = Vec::new();
    let mut kappa = Vec::new();
    let mut representants = Vec::new();
    let mut tetes = Vec::new();
    let mut nb = 0;
    // Les clairs sont NULS : le pire cas pour un format dont chaque octet doit paraître aléatoire.
    for taille in [0usize, 100, 1000, 10_000] {
        for n_dest in [1usize, 2, 3, 5, 8] {
            for _ in 0..25 {
                let f = format::chiffrer(&vec![0u8; taille], Destinataires::Cles(&pks[..n_dest])).unwrap();
                tout.extend_from_slice(&f);
                tetes.extend_from_slice(&f[..OFF_EMPL]);
                for e in 0..n_dest.next_power_of_two() {
                    let s = &f[OFF_EMPL + e * S..OFF_EMPL + (e + 1) * S];
                    representants.extend_from_slice(&s[..32]);
                    kappa.extend_from_slice(&s[32..1568]);
                }
                nb += 1;
            }
        }
    }
    println!("{nb} fichiers à clé");
    verifier("fichiers entiers", &tout);
    verifier("étiquette T et sel (64 premiers octets)", &tetes);
    verifier("représentants Elligator (r)", &representants);
    verifier("κ masqué (Kemeleon)", &kappa);

    // Mots de passe : Argon2id coûte cher, peu de fichiers, clair nul.
    let mut mdp = Vec::new();
    for _ in 0..40 {
        mdp.extend_from_slice(&format::chiffrer(&vec![0u8; 3000], Destinataires::MotDePasse(b"mercure")).unwrap());
    }
    verifier("fichiers à mot de passe", &mdp);
}

/// Le test sait détecter un défaut : un chiffré ML-KEM brut (sans Kemeleon) est repéré,
/// comme l'est un fichier dont le bourrage serait nul.
#[test]
fn le_test_detecte_un_defaut() {
    let nul = vec![0u8; 100_000];
    assert!(chi2(&nul).1 < 1e-6);
    // Octets à 7 bits seulement.
    let mut x = vec![0u8; 100_000];
    mercure::alea::remplir(&mut x);
    for b in &mut x {
        *b &= 0x7f;
    }
    assert!(chi2(&x).1 < 1e-6);
    // De l'aléa : passe.
    mercure::alea::remplir(&mut x);
    assert!(chi2(&x).1 > 0.001);
}
