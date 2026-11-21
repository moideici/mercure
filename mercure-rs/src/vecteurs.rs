//! Vecteurs de test Mercure v1 (spec/mercure-v1.md, § 10), dans `mercure-rs/vecteurs/`.
//!
//! Deux usages :
//! 1. **Interopérabilité** : chaque fichier `.mer` publié, ouvert avec la clé indiquée
//!    dans `manifeste.json`, doit redonner exactement le clair décrit. Une autre
//!    implémentation peut le vérifier sans rien connaître de la nôtre.
//! 2. **Non-régression** : avec l'aléa remplacé par un flux déterministe
//!    (`alea::deterministe`, absent du programme réel), notre chiffrement doit
//!    reproduire ces fichiers octet pour octet. Toute modification involontaire du
//!    format fait échouer le test.
//!
//! Régénérer (après un changement VOULU du format) :
//!   MERCURE_REGENERER_VECTEURS=1 cargo test --release vecteurs

use crate::alea::deterministe::avec_graine;
use crate::cles;
use crate::format::{self, Destinataires, Ouverture};
use crate::xwing::Identite;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::PathBuf;

const MDP: &str = "mercure";

enum Dest {
    MotDePasse,
    /// Nombre de destinataires ; graine du destinataire i = [i + 1 ; 32].
    Cles(u8),
}

struct Cas {
    nom: &'static str,
    dest: Dest,
    longueur: usize,
}

const CAS: &[Cas] = &[
    Cas { nom: "vide", dest: Dest::Cles(1), longueur: 0 },
    Cas { nom: "une-cle", dest: Dest::Cles(1), longueur: 13 },
    Cas { nom: "mot-de-passe", dest: Dest::MotDePasse, longueur: 13 },
    Cas { nom: "deux-cles", dest: Dest::Cles(2), longueur: 100 },
    Cas { nom: "trois-cles", dest: Dest::Cles(3), longueur: 1000 },
    Cas { nom: "huit-cles", dest: Dest::Cles(8), longueur: 1000 },
    Cas { nom: "un-bloc-exact", dest: Dest::Cles(1), longueur: 65_536 },
    Cas { nom: "deux-blocs", dest: Dest::Cles(1), longueur: 65_537 },
];

/// Clair de longueur n : octet k = (31·k + 7) mod 256.
fn clair(n: usize) -> Vec<u8> {
    (0..n).map(|k| (31 * k + 7) as u8).collect()
}

fn graine(i: u8) -> [u8; 32] {
    [i + 1; 32]
}

fn hex_sha256(x: &[u8]) -> String {
    hex::encode(Sha256::digest(x))
}

fn dossier() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vecteurs")
}

fn generer(cas: &Cas) -> Vec<u8> {
    let m = clair(cas.longueur);
    avec_graine(cas.nom.as_bytes(), || match cas.dest {
        Dest::MotDePasse => format::chiffrer(&m, Destinataires::MotDePasse(MDP.as_bytes())).unwrap(),
        Dest::Cles(n) => {
            let pks: Vec<_> = (0..n).map(|i| *Identite::depuis_graine(&graine(i)).cle_publique()).collect();
            format::chiffrer(&m, Destinataires::Cles(&pks)).unwrap()
        }
    })
}

fn manifeste(fichiers: &[(&Cas, Vec<u8>)]) -> String {
    let mut s = String::from(
        "{\n  \"format\": \"Mercure v1 : T (32) || sel (32) || N emplacements de 1632 octets, N dans {1, 2, 4, 8} || corps STREAM (spec/mercure-v1.md)\",\n  \
         \"clair\": \"octet k = (31*k + 7) mod 256, sur clair_longueur octets\",\n  \
         \"graines\": \"identité X-Wing du destinataire i (à partir de 0) : 32 octets valant i+1 ; mêmes identités que les vecteurs de Janus\",\n  \
         \"vecteurs\": [\n",
    );
    for (n, (cas, f)) in fichiers.iter().enumerate() {
        let (ouverture, emplacements) = match cas.dest {
            Dest::MotDePasse => (format!("{{ \"type\": \"mot_de_passe\", \"valeur\": \"{MDP}\" }}"), 1),
            Dest::Cles(k) => {
                let g: Vec<String> = (0..k).map(|i| format!("\"{}\"", hex::encode(graine(i)))).collect();
                (
                    format!("{{ \"type\": \"identites\", \"chacune_ouvre\": [{}] }}", g.join(", ")),
                    format::emplacements_pour(k as usize).unwrap(),
                )
            }
        };
        let m = clair(cas.longueur);
        let _ = write!(
            s,
            "    {{\n      \"nom\": \"{}\",\n      \"fichier\": \"{}.mer\",\n      \"taille\": {},\n      \
             \"emplacements\": {},\n      \"sha256_fichier\": \"{}\",\n      \"ouverture\": {},\n      \
             \"clair_longueur\": {},\n      \"sha256_clair\": \"{}\"\n    }}{}\n",
            cas.nom,
            cas.nom,
            f.len(),
            emplacements,
            hex_sha256(f),
            ouverture,
            cas.longueur,
            hex_sha256(&m),
            if n + 1 < fichiers.len() { "," } else { "" }
        );
    }
    s.push_str("  ]\n}\n");
    s
}

#[test]
fn vecteurs_reproductibles_et_ouvrables() {
    let generes: Vec<(&Cas, Vec<u8>)> = CAS.iter().map(|c| (c, generer(c))).collect();
    // Le déterminisme lui-même : deux générations identiques.
    assert_eq!(generer(&CAS[1]), generes[1].1, "génération non déterministe");

    if std::env::var("MERCURE_REGENERER_VECTEURS").is_ok() {
        std::fs::create_dir_all(dossier()).unwrap();
        for (cas, f) in &generes {
            std::fs::write(dossier().join(format!("{}.mer", cas.nom)), f).unwrap();
        }
        std::fs::write(dossier().join("manifeste.json"), manifeste(&generes)).unwrap();
    }

    for (cas, f) in &generes {
        // 1. Le fichier publié est reproduit octet pour octet.
        let publie = std::fs::read(dossier().join(format!("{}.mer", cas.nom)))
            .expect("vecteurs absents : MERCURE_REGENERER_VECTEURS=1 cargo test --release vecteurs");
        assert!(publie == *f, "{} : le format a changé (taille {} → {})", cas.nom, publie.len(), f.len());

        // 2. Le fichier publié s'ouvre, hors mode déterministe, avec chaque clé annoncée.
        let attendu = clair(cas.longueur);
        match cas.dest {
            Dest::MotDePasse => {
                let c = format::dechiffrer(&publie, Ouverture::MotDePasse(MDP.as_bytes())).unwrap();
                assert_eq!(&*c, &attendu[..]);
                assert!(format::dechiffrer(&publie, Ouverture::MotDePasse(b"mauvais")).is_err());
            }
            Dest::Cles(n) => {
                for i in 0..n {
                    let id = [Identite::depuis_graine(&graine(i))];
                    let c = format::dechiffrer(&publie, Ouverture::Identites(&id)).unwrap();
                    assert_eq!(&*c, &attendu[..], "{} : destinataire {i}", cas.nom);
                }
                let etranger = [Identite::depuis_graine(&[0xEE; 32])];
                assert!(format::dechiffrer(&publie, Ouverture::Identites(&etranger)).is_err());
            }
        }
    }
    let m = std::fs::read_to_string(dossier().join("manifeste.json")).unwrap();
    assert_eq!(m, manifeste(&generes), "manifeste désynchronisé");
}

/// Vecteurs de l'encodage texte des clés : ce sont ceux de Janus (mêmes graines, mêmes chaînes).
fn manifeste_cles() -> String {
    let graines: [(&str, [u8; 32]); 3] = [
        ("32 octets valant 0x01 (destinataire 0 des vecteurs de fichiers)", graine(0)),
        ("32 octets valant 0x02 (destinataire 1)", graine(1)),
        ("octet k = k, pour k de 0 à 31", core::array::from_fn(|k| k as u8)),
    ];
    let mut s = String::from(
        "{\n  \"encodage\": \"Identiques à ceux de Janus (janus-rs/vecteurs/cles.json). Bech32m (BIP 350). Identité : préfixe JANUS-SECRET-KEY-, majuscules, graine X-Wing de 32 octets. Clé publique : préfixe janus, minuscules, pk_M (1184 octets) suivi de pk_X (32 octets), sans limite de longueur.\",\n  \
         \"cles\": [\n",
    );
    for (n, (description, g)) in graines.iter().enumerate() {
        let id = Identite::depuis_graine(g);
        let _ = write!(
            s,
            "    {{\n      \"graine\": \"{}\",\n      \"description\": \"{description}\",\n      \"identite\": \"{}\",\n      \
             \"cle_publique_hex_sha256\": \"{}\",\n      \"cle_publique\": \"{}\"\n    }}{}\n",
            hex::encode(g),
            *cles::secrete_vers_texte(&id),
            hex_sha256(id.cle_publique()),
            cles::publique_vers_texte(id.cle_publique()),
            if n + 1 < graines.len() { "," } else { "" }
        );
    }
    s.push_str("  ]\n}\n");
    s
}

#[test]
fn vecteurs_des_cles() {
    let attendu = manifeste_cles();
    let chemin = dossier().join("cles.json");
    if std::env::var("MERCURE_REGENERER_VECTEURS").is_ok() {
        std::fs::write(&chemin, &attendu).unwrap();
    }
    let publie = std::fs::read_to_string(&chemin)
        .expect("vecteurs absents : MERCURE_REGENERER_VECTEURS=1 cargo test --release vecteurs");
    assert_eq!(publie, attendu, "l'encodage des clés a changé");
    // Et, plus fort : les mêmes chaînes que celles publiées par Janus, si ses vecteurs sont présents.
    let janus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../janus/janus-rs/vecteurs/cles.json");
    if let Ok(j) = std::fs::read_to_string(janus) {
        let lignes = |t: &str| {
            t.lines().filter(|l| l.contains("\"identite\"") || l.contains("\"cle_publique\"")).map(str::to_owned).collect::<Vec<_>>()
        };
        assert_eq!(lignes(&j), lignes(&publie), "les clés diffèrent de celles de Janus");
    }
}
