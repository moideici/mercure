//! Mercure v1 — le plus petit fichier chiffré post-quantique indistinguable de l'aléa
//! (conception en français dans docs/, spécification normative dans spec/mercure-v1.md).
//!
//! NE PAS UTILISER POUR DE VRAIS SECRETS : prototype de recherche, aucun audit externe.
//!
//! Aucun `unsafe` hors du module `memoire`, qui se limite aux appels système de
//! verrouillage de la mémoire. Les modules `alea`, `cles`, `elligator`, `kemeleon`,
//! `memoire` et `xwing` viennent de Janus (même auteur, licence MIT).

#![deny(unsafe_code)]

pub mod alea;
pub mod cles;
pub mod elligator;
pub mod format;
pub mod kemeleon;
pub mod memoire;
pub mod xwing;

#[cfg(test)]
mod vecteurs;
