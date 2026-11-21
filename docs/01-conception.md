# Mercure : conception

*21 novembre 2026. Prototype de recherche, non audité, aucune preuve écrite pour Mercure lui-même. Ne pas l'utiliser pour de vrais secrets.*

Mercure est le petit frère de [Janus](https://docs.moideici.tech/janus/). Sa devise : **le plus petit fichier chiffré post-quantique indistinguable de l'aléa.** Il est fait pour les petits fichiers du quotidien (une note, une clé SSH, un mot de passe, un scan), là où Janus, avec son surcoût fixe d'environ 92 Ko, est disproportionné.

Ce document explique les choix. La description exacte du format, que quelqu'un d'autre pourrait implémenter, est dans la [spécification](../spec/mercure-v1.md) (en anglais).

## 1. Objectifs

1. **Rester post-quantique.** Comme Janus, Mercure utilise X-Wing : ML-KEM-768 (résiste aux ordinateurs quantiques) combiné avec X25519 (résiste aux attaques connues sur ML-KEM). Il suffit que l'un des deux tienne.
2. **Chaque octet du fichier ressemble à de l'aléa.** Pas de nom d'outil en clair, pas de numéro de version, pas de champ de longueur. Quelqu'un qui regarde le fichier sans clé ne peut même pas dire que c'est du Mercure.
3. **Être petit.** Environ 1,7 Ko d'en-tête pour un destinataire, contre 92 Ko pour Janus.
4. **Tout authentifier.** Aucun octet du fichier ne peut être modifié sans que l'ouverture échoue. On vise ainsi la sécurité contre les attaques actives la plus forte (IND-CCA, voir § 4.6).
5. **Rester simple.** Un seul tag, un seul chemin de lecture, pas de cas particuliers.

**Ce que Mercure n'essaie pas d'être : un outil de déni.** Il n'a pas de « visage caché ». Si quelqu'un te force à ouvrir un fichier Mercure, il lit tout ce qu'il contient, et sait que c'est tout. **Pour le déni plausible, utilise Janus.**

## 2. Menaces

### Couvertes

| Menace | Réponse |
|---|---|
| Quelqu'un lit le fichier sans clé | Chiffrement ChaCha20-Poly1305, clé enveloppée par X-Wing ou Argon2id |
| Un ordinateur quantique, aujourd'hui ou plus tard (« récolter maintenant, déchiffrer plus tard ») | X-Wing hybride, ML-KEM-768 |
| Un filtre réseau ou un analyseur cherche « un fichier chiffré par tel outil » | Aucun octet reconnaissable : pas de magic number, représentant Elligator 2, chiffré ML-KEM codé par Kemeleon, tout le reste est du chiffré |
| Quelqu'un modifie, tronque ou prolonge le fichier | Un octet changé et le fichier est refusé (l'étiquette T couvre l'en-tête et la taille, les tags AEAD couvrent le corps, bourrage compris) |
| Quelqu'un remplace le fichier par celui d'un autre outil | Étiquettes de domaine propres (`mercure/v1/…`) : un fichier Mercure ne s'ouvre jamais comme un fichier Janus, ni l'inverse |
| Un expéditeur malveillant donne des clés différentes à des destinataires différents | L'étiquette T est liée à la clé du fichier K (engagement de clé) : tous ceux qui ouvrent le fichier obtiennent le même K, donc le même contenu |
| La taille du fichier trahit celle du clair | Bourrage PADMÉ : la taille ne révèle que ce que révèle PADMÉ (quelques pour cent près) |
| Un oracle de déchiffrement (messages d'erreur, temps) | Une seule erreur, « impossible de déchiffrer » ; toujours les 8 positions et tous les calculs |

### Non couvertes

| Menace | Pourquoi |
|---|---|
| Quelqu'un te force à ouvrir le fichier | Pas de visage caché : voir Janus |
| L'expéditeur est-il celui qu'on croit ? | Mercure n'authentifie pas l'expéditeur : tous les destinataires partagent la clé du fichier, donc l'un d'eux peut fabriquer un autre fichier valide pour les autres. Signe le clair à part si cela compte |
| Machine compromise, enregistreur de frappe, copie du clair en mémoire d'échange | Hors de portée d'un format de fichier |
| Mot de passe faible | Argon2id (64 Mio, 3 passes) ralentit l'attaque, il ne la rend pas impossible. Un mot de passe de `h` bits vaut environ `h/2` bits face à un ordinateur quantique |
| Fichiers de plusieurs gigaoctets | Mercure garde tout en mémoire. Pour les archives, Janus (qui traite en flux) ou age |
| Métadonnées du système de fichiers (nom, date) | Hors format |
| La taille elle-même | La taille suggère l'ordre de grandeur du clair, et, pour un petit fichier, du nombre de destinataires (voir § 4.4). Un fichier de 2 Ko n'est pas un fichier Janus : la taille seule désigne l'outil |
| Audit, relecture | Prototype ; aucune preuve de sécurité écrite pour Mercure lui-même |

## 3. Comparaison

| | age | Janus | **Mercure** |
|---|---|---|---|
| Post-quantique hybride | en option (greffon) | toujours | **toujours** |
| L'outil se reconnaît à l'en-tête | oui (`age-encryption.org/v1`) | non | **non** |
| Nombre de destinataires | visible exactement | caché (toujours 16 emplacements) | **caché dans une plage** (1, 2, 4 ou 8 emplacements) |
| Taille du clair | exacte | à quelques % près (PADMÉ) | **à quelques % près (PADMÉ)** |
| Déni plausible (visages cachés) | non | **oui** | **non** |
| Surcoût sur 100 octets | +200 o | +92 185 o | **+1 763 o** |
| Surcoût sur 1 Mio | +440 o (0,04 %) | +101 929 o (9,7 %) | **+42 360 o (4,0 %)** |
| Engagement de clé | oui | oui | **oui** |
| Authentifie tout le fichier | oui (MAC de l'en-tête et AEAD) | non (réserve et étiquettes des autres visages) | **oui, bourrage compris** |
| Sécurité active | — | IND-RCCA seulement | **IND-CCA visé** |
| Traitement | flux | flux | **en mémoire** |
| Destinataires maximum | illimité | 16 | **8** |

(Les chiffres d'age et de Janus sont ceux de [`janus/docs/10-evaluation.md`](https://docs.moideici.tech/janus/), § 1.1 ; ceux de Mercure sont mesurés, voir § 6.)

Mercure ne remplace ni age ni Janus. age est imbattable pour la taille quand l'indiscrétion n'est pas un objectif. Janus est le seul à offrir le déni. Mercure occupe le milieu : indiscret et post-quantique, sans le coût du déni.

## 4. Les décisions, une par une

### 4.1 Le KEM caché est celui de Janus

Pour chaque destinataire par clé publique, le fichier contient un « emplacement » de 1632 octets : le représentant Elligator 2 de l'éphémère X25519 (32 octets), le chiffré ML-KEM codé par Kemeleon et masqué (1536 octets), et la clé du fichier enveloppée (64 octets). L'éphémère X25519 est un point « sale » tiré uniformément sur toute la courbe (pas seulement dans le sous-groupe premier, ce qu'un adversaire quantique saurait détecter), et le chiffré ML-KEM est masqué par SHAKE256 du secret X25519, ce qui rend l'ensemble pseudo-aléatoire si ML-KEM **ou** X25519 tient.

**Pourquoi le reprendre tel quel ?** C'est la partie la plus délicate de Janus. Elle a une preuve de sécurité vérifiée par machine (CryptoVerif, [document 09 de Janus](https://docs.moideici.tech/janus/)) et des tests statistiques. La réutiliser exactement (code copié des modules `xwing`, `elligator`, `kemeleon`, `cles`, `alea`, `memoire` de Janus, même auteur, même licence MIT) évite d'introduire de nouvelles erreurs et rend la preuve de Mercure plus courte : seul ce qui entoure le KEM est nouveau. La seule retouche du code est l'étiquette de masque, `mercure/v1/masque` (§ 4.3).

### 4.2 Les mêmes clés que Janus

Une identité `JANUS-SECRET-KEY-1…` et une clé publique `janus1…` servent aux deux outils. Un seul fichier de clé à sauvegarder, un seul identifiant à donner à ses correspondants, pas de nouveau format de texte. Les préfixes ne sont donc pas renommés.

**Est-ce sûr ?** Utiliser une même clé dans deux protocoles est en général une mauvaise idée. Ici, les protocoles ne partagent que la fonction de décapsulation X-Wing, qui produit un secret `ss` ; chaque outil dérive ensuite ses clés avec ses propres étiquettes (`janus/v1/…` ou `mercure/v1/…`) et l'indice de l'emplacement. Un emplacement Mercure collé dans un fichier Janus (ou l'inverse) donne le même `ss`, mais une clé d'enveloppe différente : l'ouverture échoue. Cela est vérifié par un test (`un_fichier_janus_ne_s_ouvre_pas_avec_mercure`), et à la main avec les deux binaires.

### 4.3 Des étiquettes de domaine propres

Toutes les dérivations de clés commencent par `mercure/v1/` (en-tête, corps, deux enveloppes, masque). Une étiquette de domaine est un texte mélangé à la dérivation d'une clé pour que la même entrée ne donne jamais la même clé dans deux usages. Ici elles garantissent qu'un fichier Mercure ne peut pas être pris pour un fichier Janus : même avec la bonne identité, l'enveloppe ne s'ouvre pas, et l'étiquette T non plus. Le `v1` fait office de numéro de version : il n'y a pas de champ de version.

### 4.4 Un en-tête compact : 1, 2, 4 ou 8 emplacements

Janus a toujours 16 emplacements de 1632 octets, utilisés ou non, ce qui cache le nombre de destinataires mais coûte 26 Ko, auxquels s'ajoutent les 64 Kio de réserve pour les visages cachés. Mercure n'a pas de visage caché, donc pas de réserve, et il règle l'en-tête sur le besoin : `N` emplacements, avec `N` = le nombre de destinataires arrondi à la puissance de deux supérieure (1, 2, 4, 8). Les emplacements inutilisés sont de l'aléa, les destinataires sont placés à des positions tirées au hasard.

Que cache-t-on ? **Le nombre exact de destinataires** : un fichier à 3 destinataires a 4 emplacements, comme un fichier à 4. En revanche, on ne cache pas absolument l'ordre de grandeur : un fichier de 15 Ko avec un clair de 1 Ko ne peut pas avoir qu'un seul emplacement. En fait la taille du fichier est `PADMÉ(1,7 Ko × N + clair)`, donc elle ne permet de séparer `N` et la longueur du clair que si le clair est petit. Pour un fichier de quelques kilooctets, on peut borner `N` ; pour un fichier de plusieurs mégaoctets, on ne le peut pas. C'est une fuite assumée, le prix d'un en-tête 8 fois plus petit.

**Pas de champ de longueur.** Le lecteur ne sait pas `N` avant d'ouvrir un emplacement, donc il essaie **toujours les 8 positions possibles** (celles qui dépassent `N` tombent dans le corps, ou au-delà de la fin du fichier, où on lit des zéros ; elles ne s'ouvrent jamais). Le travail est le même quel que soit `N`, comme pour les 16 emplacements de Janus (pas de fuite par le temps). Une fois un emplacement ouvert, la charge enveloppée contient `K` et `N`, et le corps commence à l'octet `64 + 1632·N`.

**Le mot de passe.** Il est seul dans le fichier, comme la règle R1 de Janus (un seul mot de passe par visage), dans un emplacement de même taille qu'un emplacement de clé, avec `N = 1`. Le mode (mot de passe ou clé) ne se voit donc pas : un fichier à un destinataire a la même forme dans les deux cas. Le sel Argon2id est commun, aux mêmes octets de l'en-tête que dans les fichiers à clé (où il est aléatoire et sans usage), avec les mêmes paramètres que Janus (RFC 9106, 64 Mio, 3 passes, 4 voies).

### 4.5 Une seule étiquette qui couvre tout

Janus a 4 étiquettes (une par visage). Mercure n'a qu'un fichier, donc une étiquette :

```
T = HMAC(HKDF(K, "mercure/v1/entete"), F ‖ N ‖ sel ‖ tous les emplacements)
```

où `F` est la taille réelle du fichier. Elle a trois rôles :

- **Engagement de clé.** `T` est calculée avec une clé dérivée de `K`. Un expéditeur malveillant qui voudrait montrer des contenus différents à deux destinataires devrait mettre deux clés `K` dans deux emplacements, mais une seule des deux produirait la bonne `T`. L'autre destinataire échoue.
- **Liaison à tout l'en-tête.** Changer un octet d'un emplacement, même d'un emplacement qui n'est pas le tien, même les deux bits de poids fort du représentant Elligator (que le décodeur ignorerait sinon), fait échouer `T`. C'est ce qui ferme les malléabilités des encodages.
- **Liaison à la taille.** Ajouter ou retirer un octet change `F`, donc `T`.

### 4.6 Tout est authentifié, bourrage compris

Dans Janus, le bourrage de taille est de l'aléa écrit hors du flux chiffré, donc non authentifié (c'est le prix des visages cachés, qui vivent dans cet espace). Un attaquant peut changer ces octets sans conséquence pour le décodage, ce qui limite la sécurité active à IND-RCCA, une version un peu plus faible d'IND-CCA.

Mercure met le bourrage **dans** le flux chiffré : le clair bourré est `M ‖ 0x80 ‖ 0x00 … 0x00` (la méthode « un bit à 1 puis des zéros », celle du bourrage ISO/IEC 7816-4, déjà utilisée par la v0 de Janus), puis chiffré par STREAM. À l'ouverture, on retire les zéros de fin puis l'octet `0x80`. Ainsi **aucun octet du fichier n'est hors de l'authentification** :

| Zone | Authentifiée par |
|---|---|
| T | elle-même (comparée à la valeur recalculée) |
| sel, emplacements (utilisés ou non), N | T |
| taille du fichier | T (entrée du HMAC) |
| corps, bourrage compris | tags ChaCha20-Poly1305 de chaque bloc, drapeau de dernier bloc |

Résultat attendu : IND-CCA **strict**. Si l'adversaire ne peut produire aucun fichier valide autre que ceux qu'il a reçus (intégrité du texte chiffré, INT-CTXT), l'oracle de déchiffrement ne lui apprend rien, et la confidentialité passive suffit. Cela est testé (voir § 7 : aucune des milliers de mutations ne s'ouvre, et chaque position du fichier est modifiée une à une).

**Condition de canonicité.** Pour que la taille du corps détermine sans ambiguïté la longueur du clair bourré, le dernier bloc doit contenir au moins un octet de clair (sinon la même longueur de clair aurait deux représentations). Le chiffreur tire donc `F` dans le seau PADMÉ en écartant les 16 valeurs sur 65 552 qui tombent sur un dernier bloc vide ou tronqué.

**Reste de malléabilité.** Aucune pour un tiers. Un destinataire (qui connaît `K`) peut en revanche fabriquer un autre fichier valide : c'est l'absence d'authentification de l'expéditeur (§ 2).

### 4.7 La taille : le seau PADMÉ, appliqué à la taille minimale

La taille du fichier est tirée uniformément dans le « seau » PADMÉ de la taille minimale `Ref = H(N) + c(L+1)` (`c` est la taille chiffrée, `L+1` compte l'octet `0x80`). Les seaux des valeurs que PADMÉ produit pavent les entiers, donc `F` ne dépend du clair qu'à travers `PADMÉ(Ref)` : la taille ne révèle exactement que ce que révèle PADMÉ, et ses bits de poids faible sont uniformes (pas de signature de bourrage). Le raisonnement est celui du [document 09 de Janus](https://docs.moideici.tech/janus/), § 1 ; il n'est pas répété ici. Pour les petites tailles, la largeur du seau est de 64 octets à 2 Ko, puis 512 octets à 12 Ko, 32 Kio à 1 Mio, 2 Mio à 100 Mio (un seau PADMÉ fait toujours environ 1/16 à 1/32 de la taille).

### 4.8 Le corps : STREAM ChaCha20-Poly1305, blocs de 64 Kio

Comme Janus : un flux de blocs de 64 Kio, chacun chiffré avec ChaCha20-Poly1305, nonce = compteur de bloc plus un drapeau « dernier bloc » (empêche la troncature) ; coût de 16 octets par bloc. La clé du corps est dérivée de `K` avec `mercure/v1/corps`. L'implémentation de Mercure traite tout en mémoire et en un seul fil : pour des fichiers de quelques kilo-octets, la simplicité l'emporte.

## 5. Surcoût attendu

Pour `n` destinataires :

```
surcoût = 64 + 1632·N  (en-tête)  +  17 + 16 par bloc de 64 Kio  (corps)  +  bourrage PADMÉ
```

soit **environ 1,7 Ko par destinataire (arrondi à 1, 2, 4 ou 8)**, plus le bourrage, qui reste sous 1/16 de la taille (6,25 % au pire, 3 % en moyenne ; 2 à 4 % aux grandes tailles). L'objectif de 92 Ko → 1,7 Ko est atteint pour un destinataire : un facteur 50.

## 6. Tailles mesurées

Mesures de `mercure-rs/tests/tailles.rs` (une exécution, chaque cellule est un tirage dans le seau, l'étendue possible est donnée dessous). Clair de 0 o à 100 Mio. Les colonnes d'age viennent de la comparaison de Janus (`janus/docs/10-evaluation.md`, § 1.1).

| Clair | age, 1 clé | Mercure, 1 clé | Mercure, mot de passe | Mercure, 2 clés | Mercure, 4 clés | Mercure, 8 clés |
|---|---|---|---|---|---|---|
| 0 o | +200 | +1 772 | +1 755 | +3 544 | +6 786 | +13 777 |
| 100 o | +200 | +1 763 | +1 767 | +3 358 | +6 984 | +13 268 |
| 10 Kio | +200 (2,0 %) | +2 136 (20,9 %) | +2 183 (21,3 %) | +3 758 (36,7 %) | +7 535 (73,6 %) | +13 876 (135,5 %) |
| 1 Mio | +440 (0,04 %) | +42 360 (4,0 %) | +42 173 (4,0 %) | +53 198 (5,1 %) | +37 127 (3,5 %) | +41 193 (3,9 %) |
| 100 Mio | +25 784 (0,02 %) | +2 763 241 (2,6 %) | +2 628 461 (2,5 %) | +3 714 000 (3,5 %) | +2 686 469 (2,6 %) | +3 619 723 (3,5 %) |

Étendues possibles pour un destinataire : 0 o, +1 728 à +1 791 ; 100 o, +1 756 à +1 819 ; 10 Kio, +2 048 à +2 559 ; 1 Mio, +32 768 à +65 535 ; 100 Mio, +2 097 152 à +4 194 303.

**Lecture.**
- Pour un petit fichier (jusqu'à quelques dizaines de Kio), Mercure ajoute **environ 1,7 à 2,5 Ko** : cinquante fois moins que Janus (≈ 92 Ko), mais environ dix fois plus qu'age (200 o). C'est le prix de l'indiscrétion : 1632 octets pour un chiffré ML-KEM-768 caché, là où age écrit 32 octets d'éphémère X25519 et rien de post-quantique.
- Pour un fichier moyen ou grand, ce qui domine n'est pas l'en-tête mais le bourrage PADMÉ : 3 à 5 % pour 1 Mio, 2,5 à 3,5 % pour 100 Mio, contre 8 à 10 % pour Janus qui ajoute en plus la réserve.
- Ajouter des destinataires coûte 1632 octets chacun (arrondis à la puissance de deux).
- Le mode mot de passe a la même taille qu'une clé (le mode ne se voit pas).

## 7. Vérifications faites

Tout est dans `mercure-rs/tests/` et dans le code (`cargo test`) :

- **Allers-retours** : clairs de 0, 1, 65 535, 65 536, 65 537 octets et 1 Mio ; de 1 à 8 destinataires (chacun ouvre, un étranger échoue) ; mot de passe ; 100 Mio.
- **Mutations** : environ 2 000 mutations aléatoires par fichier, sur 5 fichiers à clé (1, 2, 3, 8 destinataires, 2 blocs), plus des fichiers à mot de passe ; en plus, **chaque position** d'un fichier est modifiée (un bit, puis tout l'octet), y compris les deux bits de poids fort des représentants. Aucune n'est acceptée, aucune ne fait paniquer. C'est la vérification expérimentale de « tout est authentifié ».
- **Troncatures** : toutes les troncatures de 1 à 40 octets, un échantillon plus profond, tous les préfixes en dessous de la taille minimale, un octet ajouté, le dernier bloc retiré.
- **Janus** : une identité écrite par Janus (vecteur publié) est lue par Mercure, produit la même clé publique (SHA-256 du manifeste de Janus), et ouvre un fichier Mercure ; les fichiers de Janus ne s'ouvrent pas avec Mercure, ni les fichiers Mercure avec Janus (vérifié avec les deux binaires).
- **Vecteurs de test** : 8 fichiers déterministes, reproduits octet pour octet, avec manifeste.
- **χ²** : sur 500 fichiers à clé de clair nul (5,4 Mo), le χ² sur les octets donne p = 0,16 ; sur le champ de l'étiquette et du sel, p = 0,95 ; sur les représentants Elligator, p = 0,20 ; sur les κ masqués, p = 0,10 ; sur les fichiers à mot de passe, p = 0,49. Le test sait aussi échouer sur un défaut (octets nuls, bit de poids fort figé).

## 8. Ce qui reste à faire

- **Preuves.** Aucune n'est écrite pour Mercure. Il faut montrer : l'indistinguabilité du fichier entier (réduction à celle de Janus, qui contient les mêmes emplacements), INT-CTXT, et IND-CCA. Le travail CryptoVerif de Janus (le KEM caché) s'applique tel quel ; il reste à modéliser l'enveloppe, l'étiquette unique et le flux.
- **Temps constant.** Le test dudect de Janus n'a pas été porté. Le travail est le même pour toute position réussie ou non, sauf la longueur de la MAC de la tentative qui réussit (elle dépend de `N`).
- **Autres clients** (Python, TypeScript, C#, Java) écrits à partir de la spécification seule, et test d'interopérabilité croisée.
- **Streaming.** Pour de gros fichiers (aujourd'hui, tout est en mémoire).
- **Fuzzing guidé par la couverture, cargo-deny, builds reproductibles, releases signées** : voir [le document 08 de Janus](https://docs.moideici.tech/janus/).
- **Relecture externe.** Rien n'a été relu par une autre personne.
