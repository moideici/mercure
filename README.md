# Mercure

**Le plus petit fichier chiffré post-quantique indistinguable de l'aléa.**

> ⚠️ **Prototype de recherche.** Aucun audit, aucune relecture, aucune preuve écrite pour Mercure lui-même. **Ne l'utilise pas pour de vrais secrets.**

Mercure est le petit frère de [Janus](https://docs.moideici.tech/janus/). Il est fait pour les **petits fichiers du quotidien** (une note, une clé, un mot de passe, un scan) : environ **1,7 Ko** de surcoût par destinataire, là où Janus en demande 92.

**Mercure n'a pas de visage caché.** Si quelqu'un te force à ouvrir un fichier, il lit tout. **Pour le déni plausible, utilise Janus.**

| | age | Janus | **Mercure** |
|---|---|---|---|
| Post-quantique hybride (ML-KEM-768 + X25519) | en option | toujours | **toujours** |
| L'outil se reconnaît au premier octet | oui | non | **non** |
| Nombre de destinataires | visible | caché (16 emplacements) | **caché dans une plage** (1, 2, 4 ou 8 emplacements) |
| Taille du clair | exacte | à quelques % près | **à quelques % près** (PADMÉ) |
| Déni plausible | non | **oui** | non |
| Tout le fichier est authentifié | oui | non (réserve) | **oui, bourrage compris** |
| Surcoût, 100 octets de clair | +200 o | +92 185 o | **+1 763 o** |
| Surcoût, 1 Mio de clair | +440 o | +101 929 o | **+42 360 o (4 %)** |

## Utilisation

```bash
cd mercure-rs
cargo build --release
./target/release/mercure cles moi.cle > moi.pub          # crée une identité (la même que celle de Janus)
./target/release/mercure chiffrer -R moi.pub note.txt note.mer
./target/release/mercure dechiffrer -i moi.cle note.mer note.txt

./target/release/mercure chiffrer -m note.txt note.mer   # avec un mot de passe (Argon2id)
./target/release/mercure dechiffrer -m note.mer -        # vers la sortie standard, vérifié en mémoire
```

- `mercure cles <fichier>` crée une identité et affiche la clé publique ; `mercure publique <fichier>` la réaffiche.
- `mercure chiffrer (-r <clé> | -R <fichier de clés> | -m)… <entrée> <sortie>` : 8 destinataires au plus ; un mot de passe est seul dans le fichier.
- `mercure dechiffrer (-i <identité>… | -m) <entrée> <sortie>`.
- `-` désigne l'entrée ou la sortie standard. Avec `dechiffrer … -`, tout est vérifié en mémoire avant d'écrire quoi que ce soit.
- L'écriture est atomique (fichier temporaire, puis renommage) et ne remplace jamais un fichier existant. Un échec ne dit jamais pourquoi : « impossible de déchiffrer ».
- Tout est traité en mémoire : Mercure est pour les petits fichiers, pas pour des archives de gigaoctets (utilise Janus ou age).

**Une seule identité pour Mercure et Janus.** Les clés `JANUS-SECRET-KEY-1…` et `janus1…` sont les mêmes. Les fichiers, eux, ne se confondent pas : les dérivations de clés ont des étiquettes propres (`mercure/v1/…`), un fichier Mercure ne s'ouvre jamais avec Janus, ni l'inverse.

## Contenu du dépôt

| Dossier | Contenu |
|---|---|
| [`docs/01-conception.md`](docs/01-conception.md) | La conception : objectifs, menaces, comparaison avec age et Janus, chaque décision justifiée, surcoût mesuré |
| [`spec/mercure-v1.md`](spec/mercure-v1.md) | **La spécification normative, en anglais** : structure, dérivations, chiffrement, ouverture pas à pas, vecteurs |
| [`mercure-rs/`](mercure-rs/) | Le prototype en Rust : bibliothèque et ligne de commande `mercure` |
| [`mercure-rs/vecteurs/`](mercure-rs/vecteurs/) | Vecteurs de test déterministes, avec manifeste |

## Ce que contient un fichier

```
T (32)  ‖  sel (32)  ‖  N emplacements de 1632 octets  ‖  corps
```

`N` vaut 1, 2, 4 ou 8 (le nombre de destinataires arrondi à la puissance de deux supérieure) ; les emplacements inutilisés sont aléatoires. Le corps est un flux ChaCha20-Poly1305 de blocs de 64 Kio qui contient le clair **et son bourrage**. `T` est un HMAC qui couvre la taille, `N`, le sel et tous les emplacements. Aucun octet n'est hors de l'authentification, donc modifier un seul octet fait échouer l'ouverture. Voir la [spécification](spec/mercure-v1.md).

## Ce qui est vérifié

- Allers-retours : 0, 1, 65 535, 65 536, 65 537 octets, 1 Mio, 100 Mio ; 1 à 8 destinataires ; mot de passe.
- Mutations : plusieurs milliers de mutations aléatoires, et chaque position d'un fichier modifiée une à une : aucune n'est acceptée, aucune ne fait paniquer.
- Troncatures refusées ; fichiers de Janus refusés ; identité de Janus acceptée.
- Vecteurs de test reproduits octet pour octet, test du χ² (500 fichiers de clair nul : p = 0,16), tailles mesurées.

## Ce qui reste

Preuves (indistinguabilité, intégrité, IND-CCA, à écrire, puis modéliser dans CryptoVerif), test de temps constant, autres clients, traitement en flux, fuzzing guidé par la couverture, relecture externe. Détails : [docs/01-conception.md, § 8](docs/01-conception.md).

## Licence

[MIT](LICENSE). Les modules `xwing`, `elligator`, `kemeleon`, `cles`, `alea` et `memoire` viennent de Janus (même auteur, même licence).
