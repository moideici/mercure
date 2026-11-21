//! Ligne de commande du prototype Mercure v1.
//!
//!   mercure cles <fichier-identité>                crée une identité, affiche la clé publique
//!   mercure publique <fichier-identité>            réaffiche la clé publique
//!   mercure chiffrer <destinataires> <entrée> <sortie>
//!   mercure dechiffrer (-i <fichier-identité>… | -m) <entrée> <sortie>
//!
//! <destinataires> : -r <clé publique>, -R <fichier de clés>, répétables (8 au plus),
//! ou -m (mot de passe, seul dans le fichier).
//!
//! Tout est traité en mémoire (Mercure vise les petits fichiers). Pour les tests
//! automatiques seulement, la variable MERCURE_MDP fournit le mot de passe sans le demander.

#![deny(unsafe_code)]

use mercure::cles;
use mercure::format::{self, Destinataires, N_MAX, Ouverture};
use mercure::memoire::{self, TexteSecret};
use mercure::xwing::{Identite, TAILLE_PK};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const AVERTISSEMENT: &str = "Prototype de recherche non audité : ne pas l'utiliser pour de vrais secrets.";

fn version() -> String {
    format!("mercure {} (format Mercure v1, prototype)", env!("CARGO_PKG_VERSION"))
}

const AIDE: &str = "\
Mercure : le plus petit fichier chiffré post-quantique indistinguable de l'aléa.
Pas de visage caché : pour le déni plausible, utilise Janus.

Usage :
  mercure cles <fichier-identité>
      Crée une identité (clé secrète) dans le fichier et affiche la clé publique.
      C'est la même identité que celle de Janus : un seul fichier sert aux deux outils.
  mercure publique <fichier-identité>
      Réaffiche la clé publique d'une identité.
  mercure chiffrer <destinataires> <entrée> <sortie>
      Chiffre <entrée> vers <sortie>.
  mercure dechiffrer (-i <fichier-identité>… | -m) <entrée> <sortie>
      Déchiffre. Ne dit jamais pourquoi un fichier ne s'ouvre pas.
  mercure --version | --help

<destinataires> :
  -r <clé publique>     clé publique en argument (répétable)
  -R <fichier>          clés publiques lues dans un fichier, une par ligne (répétable)
  -m                    mot de passe, demandé au clavier ; seul dans le fichier
  8 destinataires au plus. Le fichier cache leur nombre exact (1, 2, 4 ou 8 emplacements).

<entrée> ou <sortie> valant - : entrée standard ou sortie standard.
  Avec dechiffrer … -, tout est déchiffré et vérifié EN MÉMOIRE avant d'écrire
  quoi que ce soit : mercure dechiffrer -m note.mer - | less

Mercure garde tout en mémoire : il est fait pour les petits fichiers (notes, clés,
documents), pas pour des archives de plusieurs gigaoctets.

Exemples :
  mercure cles moi.cle > moi.pub
  mercure chiffrer -R moi.pub note.txt note.mer
  mercure chiffrer -m note.txt note.mer
  mercure dechiffrer -i moi.cle note.mer note.txt";

fn usage() -> ExitCode {
    eprintln!("{AVERTISSEMENT}\n\n{AIDE}");
    ExitCode::from(2)
}

/// Mot de passe, effacé à la destruction et verrouillé en mémoire vive.
fn lire_mdp(confirmer: bool) -> Result<TexteSecret, String> {
    if let Ok(m) = std::env::var("MERCURE_MDP") {
        return Ok(TexteSecret::new(Zeroizing::new(m)));
    }
    let m = Zeroizing::new(rpassword::prompt_password("Mot de passe : ").map_err(|e| e.to_string())?);
    if confirmer {
        let m2 = Zeroizing::new(rpassword::prompt_password("Confirmer : ").map_err(|e| e.to_string())?);
        if *m != *m2 {
            return Err("les deux mots de passe diffèrent".into());
        }
    }
    if m.is_empty() {
        return Err("mot de passe vide".into());
    }
    Ok(TexteSecret::new(m))
}

/// On écrit dans un fichier temporaire voisin, puis on renomme seulement si tout a
/// réussi. En cas d'échec, le fichier temporaire est supprimé. Jamais d'écrasement.
fn ecrire_atomique(sortie: &Path, contenu: &[u8]) -> Result<(), String> {
    if sortie.exists() {
        return Err(format!("{} existe déjà, je ne l'écrase pas", sortie.display()));
    }
    let mut tmp = PathBuf::from(sortie);
    tmp.set_extension("mercure-tmp");
    let res = (|| {
        let mut f = File::create_new(&tmp).map_err(|e| format!("{} : {e}", tmp.display()))?;
        f.write_all(contenu).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        fs::rename(&tmp, sortie).map_err(|e| e.to_string())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn ecrire_sortie(sortie: &str, contenu: &[u8]) -> Result<(), String> {
    if sortie == "-" {
        let mut out = io::stdout().lock();
        out.write_all(contenu).and_then(|_| out.flush()).map_err(|e| format!("sortie standard : {e}"))
    } else {
        ecrire_atomique(Path::new(sortie), contenu)
    }
}

/// Lit une entrée entière en mémoire, dans un tampon effacé à la destruction.
fn lire_entree(chemin: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    if chemin == "-" {
        return memoire::lire_tout(&mut io::stdin().lock()).map_err(|e| format!("entrée standard : {e}"));
    }
    let mut f = File::open(chemin).map_err(|e| format!("{chemin} : {e}"))?;
    memoire::lire_tout(&mut f).map_err(|e| format!("{chemin} : {e}"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Chiffrer,
    Dechiffrer,
}

#[derive(Default)]
struct Arguments {
    cles: Vec<[u8; TAILLE_PK]>,
    identites: Vec<Identite>,
    mdp: bool,
    positionnels: Vec<String>,
}

fn analyser(args: &[String], mode: Mode) -> Result<Arguments, String> {
    let mut a = Arguments::default();
    let mut it = args.iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "-r" if mode == Mode::Chiffrer => {
                let t = it.next().ok_or("-r attend une clé")?;
                a.cles.push(cles::publique_depuis_texte(t).ok_or("clé publique illisible")?);
            }
            "-R" if mode == Mode::Chiffrer => {
                let t = lire_texte(Path::new(it.next().ok_or("-R attend un fichier")?))?;
                for ligne in t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
                    a.cles.push(cles::publique_depuis_texte(ligne).ok_or("clé publique illisible")?);
                }
            }
            "-i" if mode == Mode::Dechiffrer => {
                a.identites.push(lire_identite(Path::new(it.next().ok_or("-i attend un fichier")?))?);
            }
            "-m" => a.mdp = true,
            s if s.len() > 1 && s.starts_with('-') => return Err(format!("option inconnue : {s}")),
            _ => a.positionnels.push(x.clone()),
        }
    }
    if a.mdp && (!a.cles.is_empty() || !a.identites.is_empty()) {
        return Err("un mot de passe ne se combine pas avec des clés : il est seul dans le fichier".into());
    }
    Ok(a)
}

fn chiffrer(args: &[String]) -> Result<(), String> {
    let a = analyser(args, Mode::Chiffrer)?;
    let [entree, sortie] = a.positionnels.as_slice() else {
        return Err("il faut une entrée et une sortie".into());
    };
    if !a.mdp && a.cles.is_empty() {
        return Err("il faut au moins un destinataire : -r, -R ou -m".into());
    }
    if a.cles.len() > N_MAX {
        return Err(format!("{N_MAX} destinataires au plus"));
    }
    let mdp = if a.mdp { Some(lire_mdp(true)?) } else { None };
    let clair = lire_entree(entree)?;
    let dest = match &mdp {
        Some(m) => Destinataires::MotDePasse(m.as_bytes()),
        None => Destinataires::Cles(&a.cles),
    };
    let fichier = format::chiffrer(&clair, dest).map_err(|e| e.to_string())?;
    ecrire_sortie(sortie, &fichier)
}

fn dechiffrer(args: &[String]) -> Result<(), String> {
    let a = analyser(args, Mode::Dechiffrer)?;
    let [entree, sortie] = a.positionnels.as_slice() else {
        return Err("il faut une entrée et une sortie".into());
    };
    let m;
    let ouv = if a.mdp {
        m = lire_mdp(false)?;
        Ouverture::MotDePasse(m.as_bytes())
    } else if a.identites.is_empty() {
        return Err("il faut -i <identité> ou -m".into());
    } else {
        Ouverture::Identites(&a.identites)
    };
    let fichier = lire_entree(entree)?;
    // Tout est déchiffré et vérifié en mémoire : rien n'est écrit en cas d'échec.
    let clair = format::dechiffrer(&fichier, ouv).map_err(|e| e.to_string())?;
    ecrire_sortie(sortie, &clair)
}

fn executer(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("--version" | "-V") => {
            println!("{}", version());
            Ok(())
        }
        _ if args.iter().any(|a| a == "--help" || a == "-h") || args.first().is_some_and(|a| a == "aide") => {
            println!("{}\n{AVERTISSEMENT}\n\n{AIDE}", version());
            Ok(())
        }
        Some("cles") if args.len() == 2 && !args[1].starts_with('-') => {
            let id = Identite::generer();
            let pub_txt = cles::publique_vers_texte(id.cle_publique());
            let contenu = Zeroizing::new(format!(
                "# Identité (PROTOTYPE), utilisable avec Mercure et avec Janus. Clé publique :\n# {pub_txt}\n{}\n",
                *cles::secrete_vers_texte(&id)
            ));
            ecrire_atomique(Path::new(&args[1]), contenu.as_bytes())?;
            println!("{pub_txt}");
            Ok(())
        }
        Some("publique") if args.len() == 2 => {
            let id = lire_identite(Path::new(&args[1]))?;
            println!("{}", cles::publique_vers_texte(id.cle_publique()));
            Ok(())
        }
        Some("chiffrer") => chiffrer(&args[1..]),
        Some("dechiffrer") => dechiffrer(&args[1..]),
        _ => Err(String::new()),
    }
}

/// Lit un fichier de clés en UTF-8 ou en UTF-16 (avec BOM) : la redirection `>`
/// de Windows PowerShell 5 écrit en UTF-16.
fn lire_texte(chemin: &Path) -> Result<Zeroizing<String>, String> {
    let octets = Zeroizing::new(fs::read(chemin).map_err(|e| format!("{} : {e}", chemin.display()))?);
    let illisible = || format!("{} : encodage de texte non reconnu", chemin.display());
    let utf16 = |o: &[u8], le: bool| {
        let unites: Vec<u16> = o
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&p| if le { u16::from_le_bytes(p) } else { u16::from_be_bytes(p) })
            .collect();
        String::from_utf16(&unites).map_err(|_| illisible())
    };
    let texte = match octets.as_slice() {
        [0xFF, 0xFE, reste @ ..] => utf16(reste, true)?,
        [0xFE, 0xFF, reste @ ..] => utf16(reste, false)?,
        [0xEF, 0xBB, 0xBF, reste @ ..] => String::from_utf8(reste.to_vec()).map_err(|_| illisible())?,
        o => String::from_utf8(o.to_vec()).map_err(|_| illisible())?,
    };
    Ok(Zeroizing::new(texte))
}

fn lire_identite(chemin: &Path) -> Result<Identite, String> {
    let t = lire_texte(chemin)?;
    t.lines()
        .map(str::trim)
        .find(|l| cles::est_ligne_secrete(l))
        .and_then(cles::secrete_depuis_texte)
        .ok_or_else(|| format!("{} : identité illisible", chemin.display()))
}

fn main() -> ExitCode {
    memoire::durcir_processus();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match executer(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.is_empty() => usage(),
        Err(e) => {
            eprintln!("mercure : {e}");
            ExitCode::FAILURE
        }
    }
}
