//! Tests de la ligne de commande `mercure`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn dossier(nom: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("mercure-test-{}-{nom}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn mercure(args: &[&str], mdp: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_mercure"));
    c.args(args);
    match mdp {
        Some(m) => c.env("MERCURE_MDP", m),
        None => c.env_remove("MERCURE_MDP"),
    };
    c.output().unwrap()
}

fn avec_stdin(args: &[&str], entree: &[u8], mdp: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_mercure"));
    c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(m) = mdp {
        c.env("MERCURE_MDP", m);
    }
    let mut e = c.spawn().unwrap();
    e.stdin.take().unwrap().write_all(entree).unwrap();
    e.wait_with_output().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn version_et_aide() {
    let v = mercure(&["--version"], None);
    assert!(v.status.success());
    assert!(String::from_utf8_lossy(&v.stdout).starts_with("mercure "));
    let a = mercure(&["--help"], None);
    assert!(a.status.success());
    let t = String::from_utf8_lossy(&a.stdout);
    for mot in ["cles", "publique", "chiffrer", "dechiffrer", "-r", "-R", "-m", "-i", "Janus"] {
        assert!(t.contains(mot), "l'aide ne parle pas de {mot}");
    }
    assert_eq!(mercure(&[], None).status.code(), Some(2));
}

#[test]
fn cles_chiffrer_dechiffrer() {
    let d = dossier("cles");
    let (cle, pubf, clair, chif, sortie) =
        (d.join("moi.cle"), d.join("moi.pub"), d.join("note.txt"), d.join("note.mer"), d.join("sortie.txt"));
    let pk = mercure(&["cles", s(&cle)], None);
    assert!(pk.status.success());
    let pk = String::from_utf8(pk.stdout).unwrap().trim().to_owned();
    assert!(pk.starts_with("janus1"));
    // « publique » redonne la même clé ; le fichier d'identité est celui de Janus (JANUS-SECRET-KEY-1…).
    assert_eq!(String::from_utf8(mercure(&["publique", s(&cle)], None).stdout).unwrap().trim(), pk);
    assert!(fs::read_to_string(&cle).unwrap().contains("JANUS-SECRET-KEY-1"));
    // On n'écrase jamais une identité.
    assert!(!mercure(&["cles", s(&cle)], None).status.success());

    fs::write(&clair, "bonjour Mercure\n").unwrap();
    fs::write(&pubf, format!("# ma clé\n{pk}\n\n")).unwrap();
    let r = mercure(&["chiffrer", "-R", s(&pubf), s(&clair), s(&chif)], None);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    // Même fichier chiffré avec -r.
    let chif2 = d.join("note2.mer");
    assert!(mercure(&["chiffrer", "-r", &pk, s(&clair), s(&chif2)], None).status.success());
    assert!(fs::metadata(&chif).unwrap().len() >= 1700);
    assert!(fs::metadata(&chif).unwrap().len() < 2000);
    // Refuse d'écraser.
    assert!(!mercure(&["chiffrer", "-r", &pk, s(&clair), s(&chif)], None).status.success());

    let r = mercure(&["dechiffrer", "-i", s(&cle), s(&chif), s(&sortie)], None);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(fs::read(&sortie).unwrap(), fs::read(&clair).unwrap());
    assert!(r.stdout.is_empty());
}

#[test]
fn mot_de_passe_et_entrees_standard() {
    let d = dossier("mdp");
    let chif = d.join("n.mer");
    let r = avec_stdin(&["chiffrer", "-m", "-", s(&chif)], b"depuis stdin", Some("sesame"));
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let r = mercure(&["dechiffrer", "-m", s(&chif), "-"], Some("sesame"));
    assert!(r.status.success());
    assert_eq!(r.stdout, b"depuis stdin");
    // Chiffré sur la sortie standard, puis déchiffré depuis l'entrée standard.
    let c = avec_stdin(&["chiffrer", "-m", "-", "-"], b"tube", Some("sesame"));
    assert!(c.status.success());
    let o = avec_stdin(&["dechiffrer", "-m", "-", "-"], &c.stdout, Some("sesame"));
    assert!(o.status.success());
    assert_eq!(o.stdout, b"tube");
}

#[test]
fn echec_sans_fichier_ni_trace() {
    let d = dossier("echec");
    let (cle, autre, clair, chif, sortie) =
        (d.join("a.cle"), d.join("b.cle"), d.join("c.txt"), d.join("c.mer"), d.join("s.txt"));
    let pk = String::from_utf8(mercure(&["cles", s(&cle)], None).stdout).unwrap().trim().to_owned();
    mercure(&["cles", s(&autre)], None);
    fs::write(&clair, "secret").unwrap();
    assert!(mercure(&["chiffrer", "-r", &pk, s(&clair), s(&chif)], None).status.success());

    // Mauvaise identité : l'erreur est unique, rien n'est écrit, aucun fichier temporaire ne reste.
    let r = mercure(&["dechiffrer", "-i", s(&autre), s(&chif), s(&sortie)], None);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("impossible de déchiffrer"));
    assert!(!sortie.exists());
    // Mauvais mot de passe sur un fichier à clé, fichier tronqué, fichier quelconque : même erreur.
    let tronque = d.join("t.mer");
    let b = fs::read(&chif).unwrap();
    fs::write(&tronque, &b[..b.len() - 1]).unwrap();
    for (args, mdp) in [
        (vec!["dechiffrer", "-i", s(&cle), s(&tronque), s(&sortie)], None),
        (vec!["dechiffrer", "-m", s(&chif), s(&sortie)], Some("faux")),
        (vec!["dechiffrer", "-i", s(&cle), s(&clair), s(&sortie)], None),
    ] {
        let r = mercure(&args, mdp);
        assert!(!r.status.success());
        assert!(String::from_utf8_lossy(&r.stderr).contains("impossible de déchiffrer"));
    }
    assert!(!sortie.exists());
    let restes: Vec<_> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(restes.iter().all(|n| !n.to_string_lossy().contains("tmp")), "{restes:?}");
    // Rien sur la sortie standard non plus.
    let r = mercure(&["dechiffrer", "-i", s(&autre), s(&chif), "-"], None);
    assert!(!r.status.success() && r.stdout.is_empty());
}

#[test]
fn arguments_invalides() {
    let d = dossier("args");
    let clair = d.join("x");
    fs::write(&clair, "x").unwrap();
    let sortie = d.join("y");
    // Pas de destinataire.
    assert!(!mercure(&["chiffrer", s(&clair), s(&sortie)], None).status.success());
    // Option inconnue.
    assert!(!mercure(&["chiffrer", "--cache", s(&clair), s(&sortie)], Some("m")).status.success());
    // Mot de passe vide refusé par l'invite : ici via variable vide, accepté par la bibliothèque mais
    // pas par l'outil interactif ; on vérifie seulement qu'une entrée absente échoue proprement.
    let r = mercure(&["chiffrer", "-m", "/nexiste/pas", s(&sortie)], Some("m"));
    assert!(!r.status.success());
    assert!(!sortie.exists());
}

#[test]
fn plus_de_huit_destinataires_refuse() {
    let d = dossier("neuf");
    let mut cles = String::new();
    for i in 0..9 {
        let f = d.join(format!("{i}.cle"));
        let pk = String::from_utf8(mercure(&["cles", s(&f)], None).stdout).unwrap();
        cles.push_str(&pk);
    }
    let liste = d.join("liste.pub");
    fs::write(&liste, cles).unwrap();
    let clair = d.join("x");
    fs::write(&clair, "x").unwrap();
    let r = mercure(&["chiffrer", "-R", s(&liste), s(&clair), s(&d.join("y.mer"))], None);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("8"));
    assert!(!d.join("y.mer").exists());
}
