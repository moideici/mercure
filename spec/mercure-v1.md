# The Mercure v1 file format

**Status:** draft, 21 November 2026. Research prototype: not audited, no external review, not for real secrets.

**Reference implementation:** [`mercure-rs/`](../mercure-rs/) (Rust). **Test vectors:** [`mercure-rs/vecteurs/`](../mercure-rs/vecteurs/).

**Design rationale** (in French): [`docs/01-conception.md`](../docs/01-conception.md). This document is the normative description; where it and the French document disagree, this document and the test vectors win, and the disagreement is a bug to report.

Mercure is the small sibling of [Janus](https://docs.moideici.tech/janus/). It reuses Janus's hidden key encapsulation (Janus spec v1, § 5, restated here so that this document is self-contained), keys and password stretching. It drops hidden faces and the fixed 16-slot header, and it authenticates every byte of the file.

---

## 1. Overview

Mercure encrypts one message to one or more recipients (at most 8), each given either by a password (then it is the only recipient) or by a post-quantum hybrid public key (X-Wing: ML-KEM-768 + X25519). It aims to be **the smallest post-quantum encrypted file whose every byte is indistinguishable from random**. Its properties:

1. **Every byte of a Mercure file is indistinguishable from random.** No magic number, no version field, no length field, no algorithm identifier. The X25519 ephemeral is hidden with Elligator 2, the ML-KEM ciphertext with Kemeleon, and the file size is randomized in a PADMÉ bucket.
2. **Compact header.** The header has `N ∈ {1, 2, 4, 8}` recipient slots, `N` being the number of recipients rounded up to a power of two. Unused slots are random. The header costs `64 + 1632·N` bytes.
3. **Everything is authenticated.** One header tag `T` covers the file size, `N`, the salt and all slots; the body is an AEAD stream that contains the padded plaintext, so padding is authenticated too. No byte of the file can be changed without making opening fail. This is what makes strict IND-CCA possible (§ 9).
4. **No hidden face.** Mercure offers no plausible deniability. For that, use Janus.

A file is:

```
offset        size           content
0             32             T          header tag (HMAC-SHA-256)
32            32             salt       Argon2id salt
64            N × 1632       E_0 … E_(N−1)   recipient slots
H(N)          F − H(N)       body       STREAM ciphertext of the padded plaintext

H(N) = 64 + 1632·N,    F = total file size
```

## 2. Conventions

- MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119.
- `‖` is concatenation. `0^n` is `n` zero bytes. `BE64(x)` is the 8-byte big-endian encoding of an unsigned integer `x < 2^64`. `byte(i)` is the single byte of value `i`.
- `random(n)` is `n` bytes from a cryptographically secure random generator. "Uniform in `[a, b]`" includes both bounds, and MUST be sampled without bias (e.g. by rejection).
- Strings in quotes, such as `"mercure/v1/corps"`, denote their ASCII bytes, without a terminator. The labels are French words; they are part of the format and MUST be used exactly as written.
- `⌈x/y⌉` is integer division rounded up.

### 2.1 Primitives

| Name | Definition |
|---|---|
| `SHA-256`, `HMAC-SHA-256` | FIPS 180-4, RFC 2104 |
| `HKDF(ikm, info)` | HKDF-SHA-256 (RFC 5869) with an absent salt (i.e. 32 zero bytes), output length 32 |
| `SHA3-256`, `SHAKE256(x, n)` | FIPS 202; `SHAKE256(x, n)` is the first `n` bytes of output |
| `AEAD.Seal(k, n, p)` | ChaCha20-Poly1305 (RFC 8439), 32-byte key, 12-byte nonce, empty associated data; output is ciphertext ‖ 16-byte tag |
| `Argon2id(pw, salt)` | Argon2id version `0x13` (RFC 9106), memory 65 536 KiB, 3 passes, parallelism 4, no secret, no associated data, 32-byte output |
| `ML-KEM-768` | FIPS 203, final version (August 2024); `Encaps` returns the shared key `ss_M` and the ciphertext `ct_M` |
| `X25519(k, u)` | RFC 7748, including scalar clamping; `u` and the output are 32-byte little-endian |

### 2.2 Constants

| Name | Value | Meaning |
|---|---|---|
| `N_MAX` | 8 | maximum number of slots, hence of recipients |
| `S` | 1632 | slot size |
| `H(N)` | `64 + 1632·N` | header size for `N` slots |
| `TB` | 65 536 | plaintext block size |
| `TC` | 65 552 | encrypted block size, `TB + 16` |

Domain-separation labels. They all start with `"mercure/"`, so that a Mercure value can never be mistaken for a Janus value (whose labels start with `"janus/"`), and the reverse:

| Label | Use |
|---|---|
| `"mercure/v1/entete"` | header-tag key |
| `"mercure/v1/corps"` | body key |
| `"mercure/v1/emballage/xwing"` | slot wrapping key, public-key recipient |
| `"mercure/v1/emballage/mdp"` | slot wrapping key, password recipient |
| `"mercure/v1/masque"` | Kemeleon ciphertext mask |

The `v1` in each label *is* the version number: there is no version field.

## 3. Keys

Keys are **exactly those of Janus**: one identity serves both tools. This section restates the Janus definitions.

### 3.1 Identity and public key

An **identity** (secret key) is a 32-byte seed. The key pair is derived as in X-Wing (`draft-connolly-cfrg-xwing-kem-11`):

```
expanded = SHAKE256(seed, 96)
(ek_M, dk_M) = ML-KEM-768.KeyGen_internal(d = expanded[0:32], z = expanded[32:64])
sk_X = expanded[64:96]
pk_X = X25519(sk_X, 9)
pk   = ek_M ‖ pk_X                       (1184 + 32 = 1216 bytes)
```

A public key MUST be rejected if its ML-KEM part fails the FIPS 203 encapsulation-key check, or if `pk_X` is not canonical (bit 255 set, or value ≥ p). Implementations MUST NOT reject a canonical low-order `pk_X` (as in X-Wing, the shared secret then rests on ML-KEM alone).

### 3.2 X-Wing combiner

```
XWingLabel = 5c 2e 2f 2f 5e 5c                    (the 6 ASCII bytes \.//^\)
Combine(ss_M, ss_X, ct_X, pk_X) = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)
```

Implementations SHOULD check their key derivation and combiner against test vector 1 of the X-Wing draft's appendix C (see the Janus spec, § 3.2, for the values). Test vector `cles.json` (§ 10) gives the key pairs used by the file vectors.

### 3.3 Text encoding of keys

Bech32m (BIP 350), identical to Janus (Janus spec, § 3.3):

| Key | Human-readable part | Case | Data | Length |
|---|---|---|---|---|
| Identity | `JANUS-SECRET-KEY-` | upper | the 32-byte seed | 76 characters |
| Public key | `janus` | lower | the 1216-byte `pk` | 1958 characters |

The prefixes are deliberately not renamed: an identity written by Janus is read by Mercure and the reverse. The checksum is computed on the lowercase form; decoders MUST accept all-lowercase or all-uppercase, and MUST reject mixed case, a wrong prefix, a wrong checksum, a wrong data length and bad padding. The identity-file convention (a UTF-8 text file whose first `JANUS-SECRET-KEY-1…` line is the identity, `#` lines being comments) and the public-key-file convention (one public key per line) are also those of Janus. These are conventions of the tools, not part of the encrypted format.

## 4. Passwords

A password is an arbitrary byte string, UTF-8 for text, never normalized. A password is **alone** in a file (§ 7, rule R1). It is stretched once per opening:

```
A = Argon2id(password, salt)
```

The `salt` is header bytes `[32, 64)`. Key-recipient files carry a random salt that nothing uses; it is still authenticated by `T`.

## 5. Slots

A slot is 1632 bytes:

```
offset   size   content
0        32     r       Elligator 2 representative (public-key slots)
32       1536   κ'      masked Kemeleon encoding of ct_M (public-key slots)
1568     64     W       wrapped payload
```

In a password slot and in an unused slot, the first 1568 bytes are random. In an unused slot `W` is random too. A password slot has the **same size** as a public-key slot, so the mode does not show.

### 5.1 The wrap

The payload is 48 bytes:

```
payload = K ‖ byte(N) ‖ 0^15           K: 32-byte file key, N ∈ {1, 2, 4, 8}
```

For the slot at index `i` (0 ≤ i < N) and a wrapping key `k_i`:

```
W = AEAD.Seal(k_i, 0^12, payload)          (48 + 16 = 64 bytes)

password recipient:    k_i = HKDF(A,  "mercure/v1/emballage/mdp"   ‖ byte(i))
public-key recipient:  k_i = HKDF(ss, "mercure/v1/emballage/xwing" ‖ byte(i))
```

The constant nonce is safe because every wrapping key is used once: it depends on the slot index, and on a fresh `ss` or on the fresh `salt`. The 15 reserved bytes MUST be zero; a reader MUST reject a payload where they are not.

### 5.2 Hidden X-Wing encapsulation (sender)

Given the recipient's `pk = ek_M ‖ pk_X`:

1. **Ephemeral point.** Pick a point `P` **uniformly among all points of Curve25519**, in the full group of order `8ℓ` (ℓ = 2^252 + 27742317777372353535851937790883648493), together with a scalar `s` such that `P = s·G` for a fixed point `G` of order `8ℓ`. Recommended method:
   - `s` uniform in `[0, 8ℓ − 1]`;
   - `u(G) = bb72312170e8156f7a836313f85bee9b1fdce926ba9804a29e8d137ec67f2533` (little-endian; `G` = Ed25519 base point plus a point of order 8);
   - `ct_X = u(P) = Ladder(s, u(G))`, where `Ladder` is the Montgomery ladder of RFC 7748 **without clamping**, run on all 256 bits of `s` (the loop starts at bit 255, not 254).

   A **clamped** scalar MUST NOT be used (it covers half of the prime-order subgroup, which an adversary able to compute discrete logarithms can test). A point from the prime-order subgroup only MUST NOT be used either (about 7 in 8 random points are not in it).
2. **Representative.** Compute an Elligator 2 representative `r` of `ct_X` (§ 5.4). If `ct_X` has none (about half the time), go back to step 1.
3. **X25519 secret.** `ss_X = Ladder(s, pk_X)` (all bits of `s`, no clamping). The recipient computes the same value as `X25519(sk_X, ct_X)`: its clamped scalar is a multiple of 8, which cancels the low-order component of `P`.
4. **ML-KEM.** `(ss_M, ct_M) = ML-KEM-768.Encaps(ek_M)`.
5. **Shared secret.** `ss = Combine(ss_M, ss_X, ct_X, pk_X)`.
6. **Encoding and mask.** `κ = Kemeleon.EncodeCtxt(ct_M)` (§ 5.5), then
   ```
   κ' = κ ⊕ SHAKE256("mercure/v1/masque" ‖ ss_X ‖ ct_X, 1536)
   ```
   The mask makes `κ'` pseudorandom if *either* ML-KEM (MLWE) *or* X25519 holds.
7. The slot holds `r ‖ κ' ‖ W`, with `W` wrapped under `HKDF(ss, "mercure/v1/emballage/xwing" ‖ byte(i))`.

### 5.3 Hidden X-Wing decapsulation (recipient)

Given a slot and the identity's `dk_M`, `sk_X`, `pk_X`:

```
ct_X = Elligator2.Map(r)                 (§ 5.4)
ss_X = X25519(sk_X, ct_X)
κ    = κ' ⊕ SHAKE256("mercure/v1/masque" ‖ ss_X ‖ ct_X, 1536)
ct_M = Kemeleon.DecodeCtxt(κ)            (cannot fail)
ss_M = ML-KEM-768.Decaps(dk_M, ct_M)     (implicit rejection: never fails)
ss   = Combine(ss_M, ss_X, ct_X, pk_X)
```

None of these steps can fail: a slot that is not for this identity yields an unrelated `ss`, and the wrap then fails to open (§ 8).

### 5.4 Elligator 2 on Curve25519

Field `GF(p)`, `p = 2^255 − 19`; Montgomery curve `v² = u³ + A·u² + u`, `A = 486662`. A field element is 32 little-endian bytes, canonical (`< p`).

**Map** (decoding; RFC 9380 § 6.7.1 `map_to_curve_elligator2` with `Z = 2`, `u` coordinate only):

```
Map(r32):
    r  = little-endian integer of r32, with bits 254 and 255 cleared
    x1 = −A / (1 + 2·r²)        (1 + 2·r² is never 0: −1/2 is not a square, as p ≡ 5 mod 8)
    if g(x1) = x1³ + A·x1² + x1 is a square (0 counts as a square): u = x1
    else: u = −x1 − A
    return u, as 32 canonical little-endian bytes
```

**Representative** (encoding; Bernstein, Hamburg, Krasnova, Lange 2013):

```
Representative(u):
    den = −2·u·(u + A)
    if den = 0 or den is not a square: no representative
    t   = u or u + A, chosen uniformly at random
    r   = t / sqrt(den)                (either square root)
    if r > (p − 1)/2: r = p − r
    r32 = r as 32 little-endian bytes; set bits 254 and 255 of r32 to two uniform random bits
```

These three random choices (`t`, the root normalization, the two top bits) make `r32` statistically uniform over all 2^256 strings when `P` is uniform. They are REQUIRED for indistinguishability, not for interoperability. Note that the two top bits of `r32` are ignored by `Map`: this is a malleability of the encoding, which `T` catches (§ 7, § 8).

### 5.5 Kemeleon encoding of ML-KEM-768 ciphertexts

`draft-irtf-cfrg-kemeleon-02`, default (non-rejecting) variant, vectors written **big-endian**. Parameters: `q = 3329`, `n = 256`, `k = 3`, `d_u = 10`, `d_v = 4`. `Compress_d`, `Decompress_d`, `ByteEncode_d`, `ByteDecode_d` are those of FIPS 203. A ciphertext `ct_M` (1088 bytes) is `ByteEncode_10(c_1) ‖ ByteEncode_4(c_2)`, where `c_1` holds 3 × 256 coefficients and `c_2` 256 coefficients.

```
EncodeCtxt(ct_M):                                         (1088 → 1536 bytes)
    parse ct_M into c_1[0..768] (10-bit) and c_2[0..256] (4-bit)
    for every coefficient c (with its d ∈ {10, 4}):
        a = uniform element of { x ∈ [0, q−1] : Compress_d(x) = c }
    split the resulting 1024 values into 4 vectors of 256: u_0, u_1, u_2 (from c_1, in order), v (from c_2)
    return VectorEncode(u_0) ‖ VectorEncode(u_1) ‖ VectorEncode(u_2) ‖ VectorEncode(v)

VectorEncode(a[0..256]):                                  (→ 384 bytes)
    R = Σ_{i=0}^{255} a[i]·q^i
    m = uniform integer in [0, ⌊(2^3072 − 1 − R) / q^256⌋]
    return R + m·q^256, as a 384-byte big-endian integer

DecodeCtxt(κ):                                            (1536 → 1088 bytes, never fails)
    for each 384-byte block j = 0..3, as a big-endian integer R_j:
        a_j[i] = ⌊R_j / q^i⌋ mod q,  for i = 0..255
    c_1 = Compress_10 of a_0, a_1, a_2 (768 values);  c_2 = Compress_4 of a_3
    return ByteEncode_10(c_1) ‖ ByteEncode_4(c_2)
```

The preimage and `m` MUST be (statistically) uniform; the reference implementation stays within 2^-77 of uniform.

## 6. Sizes and layout

### 6.1 Padded plaintext and body

Let `M` be the message, `L = |M|`. The **padded plaintext** is

```
Q = M ‖ 0x80 ‖ 0^z            (z ≥ 0 zero bytes), |Q| = P ≥ L + 1
```

`Q` is encrypted as a whole by the STREAM construction of § 7.1: the padding is *inside* the encrypted stream, hence authenticated. The body size is

```
blocks(P) = max(1, ⌈P / TB⌉)
c(P)      = P + 16·blocks(P)             body size for a padded plaintext of P bytes
```

A body size `B` is **canonical** if `B > 0` and the last block holds at least one plaintext byte, i.e. `B − (⌈B/TC⌉ − 1)·TC ≥ 17`. For a canonical `B`, the padded length is uniquely determined: `P = B − 16·⌈B/TC⌉`. A body that is not canonical is invalid.

### 6.2 Number of slots

For `n` recipients (`1 ≤ n ≤ 8`), `N` is the smallest element of `{1, 2, 4, 8}` that is `≥ n`. A password counts as one recipient (`N = 1`).

### 6.3 File size

```
Ref = H(N) + c(L + 1)                       minimal file size
X   = PADME(Ref)
F   = uniform integer in [X, X + BucketMask(X)] such that F − H(N) is canonical
```

`PADME` is the padding function of Nikitin et al. (2019):

```
PADME(L):
    if L < 2: return L
    E = ⌊log2 L⌋
    S = ⌊log2 E⌋ + 1
    mask = 2^(E − S) − 1
    return (L + mask) & ~mask

BucketMask(X):
    if X < 2: return 0
    E = ⌊log2 X⌋
    S = ⌊log2 E⌋ + 1
    return 2^(E − S) − 1
```

The buckets `[X, X + BucketMask(X)]` of the values `X` that PADME outputs tile the integers, so `F` depends on `(L, N)` only through `PADME(Ref)`: the size leaks exactly what PADME leaks, and its low-order bits are uniform (up to the exclusion of non-canonical values, which are 16 out of every 65 552 candidates and are all absent from valid files). Since `F ≥ Ref`, the padded length `P` derived from `F` always satisfies `P ≥ L + 1`.

Readers do not check that `F` follows this rule (any canonical `F` with room for a decryptable stream opens); encryptors MUST follow it.

**What the size reveals.** `F` reveals `PADME(H(N) + c(L+1))` up to the bucket: for very small files this bounds `N` (a file of 3 000 bytes has `N ≤ 2`), but for files of several kilobytes `N` and `L` cannot be separated by the size alone. The number of recipients is therefore hidden *within the PADMÉ bucket*, not absolutely.

## 7. Encryption

Inputs: a message `M`, and either one password or 1 to 8 distinct public keys.

**Rules.**
- R1: a password is alone: a file has either exactly one password and no key, or only keys.
- R2: slot positions are drawn at random (step 4).
- R3: at most 8 recipients; a public key MUST NOT appear twice; every public key MUST pass the checks of § 3.1. An encryptor MUST refuse inputs that break R1 or R3.

**Procedure:**

1. Compute `N` (§ 6.2), `F` (§ 6.3), `H = H(N)`, `B = F − H`, `P = B − 16·⌈B/TC⌉`.
2. Fill header bytes `[0, H)` with random bytes. `salt` = header bytes `[32, 64)`. Slots not used below, and `T`, keep their random bytes until `T` is overwritten in step 6.
3. Draw `K = random(32)` and form `payload = K ‖ byte(N) ‖ 0^15`.
4. Choose a uniform random permutation `π` of `{0, …, N−1}`. Recipient number `j` (in any fixed order) gets slot index `π(j)`.
5. For each recipient at slot index `i`:
   - password: write `W` at slot offset 1568, with `k_i` from `A = Argon2id(password, salt)`; the rest of the slot stays random;
   - public key: run § 5.2 and write `r ‖ κ' ‖ W`.
6. Compute and write the tag:
   ```
   T = HMAC-SHA-256(HKDF(K, "mercure/v1/entete"),  BE64(F) ‖ byte(N) ‖ header[32 : H])
   ```
   `header[32 : H]` is the salt and all `N` slots, as written in step 5. `F` is the total size of the file. `T` goes to bytes `[0, 32)`.
7. Write the body, of exactly `B` bytes (§ 7.1).

### 7.1 Body encryption (STREAM)

```
K_body = HKDF(K, "mercure/v1/corps")
Q = M ‖ 0x80 ‖ 0^(P − L − 1)
n = blocks(P); split Q into blocks Q_0 … Q_(n−1) of TB bytes; the last one is shorter or equal to TB, and is never empty
nonce_j = 0^3 ‖ BE64(j) ‖ byte(1 if j = n − 1 else 0)            (12 bytes)
body = AEAD.Seal(K_body, nonce_0, Q_0) ‖ … ‖ AEAD.Seal(K_body, nonce_(n−1), Q_(n−1))
```

The final-block flag prevents truncation; the counter prevents reordering.

## 8. Decryption

Input: a file of `F` bytes, and **either** one password **or** one or more identities. There is a single, uninformative error, "cannot decrypt".

1. If `F < H(1) + 17`: fail. Let `salt = file[32 : 64]`.
2. **Candidates.** Try every slot position `i = 0 … 7`, always all 8, even after a success and even if `i ≥ N`. Slot `i` is the 1632 bytes at offset `64 + 1632·i`, completed with zero bytes if they extend past the end of the file (positions beyond `N` read body bytes, or zeros: they never open).
   - password: compute `A` once, then for each `i`: `k_i = HKDF(A, "mercure/v1/emballage/mdp" ‖ byte(i))`;
   - identities: for each `i` and each identity: decapsulate (§ 5.3), then `k_i = HKDF(ss, "mercure/v1/emballage/xwing" ‖ byte(i))`.

   Open `W` with `k_i` and nonce `0^12`. On success, parse the payload `K ‖ byte(N) ‖ 0^15`; on failure use 48 zero bytes.
3. **Tags.** For **every** attempt, successful or not, compute `T' = HMAC-SHA-256(HKDF(K, "mercure/v1/entete"), BE64(F) ‖ byte(N) ‖ file[32 : H(N)])`, where `F` is the **actual size of the file** and `K`, `N` come from the attempt (when the wrap did not open or its payload is malformed, use `N = 8` and the zero key, so that the work is the same). The attempt is **valid** if all of the following hold:
   - the wrap opened;
   - `N ∈ {1, 2, 4, 8}`, `i < N`, the 15 reserved bytes are zero;
   - `H(N) + 17 ≤ F`;
   - `T'` equals `file[0 : 32]`.

   The comparison MUST be constant-time.
4. If there is no valid attempt: fail. If there are several, they MUST carry the same `(K, N)` (two different valid pairs would be an HMAC collision); otherwise fail. Continue with that `(K, N)`.
5. **Body.** Let `B = F − H(N)`. Require that `B` is canonical (§ 6.1); let `n = ⌈B/TC⌉`. Decrypt the `n` blocks at file offset `H(N)` (§ 7.1, same nonces). Any block failing authentication fails the whole decryption.
6. **Unpadding.** Remove trailing zero bytes of the decrypted stream; the last remaining byte MUST be `0x80`, otherwise fail; remove it. The rest is `M`.

**Requirements:**
- An implementation that streams plaintext before the last block is verified MUST make the caller discard all output on failure. The reference tool decrypts fully in memory and releases nothing on failure.
- The work of steps 2 to 4 MUST NOT depend on which slot matched, or on whether any did: same Argon2id, same 8 positions, same MACs (up to the length of the MAC input of a successful attempt, which depends on `N`: at most 13 120 bytes of HMAC input, a difference that only reveals `N` to someone who already holds a valid credential).
- **Every byte of the file is covered**: `T` covers `F`, `N`, the salt and the slots, and is itself compared; the body is covered by the AEAD tags, padding included; bytes at slot positions `i ≥ N` are body bytes. Consequently an implementation MUST NOT accept a file that differs from a valid file in any byte.

## 9. Security properties (summary)

This is a statement of intent, not a result. **No proof has been written for Mercure yet**; the properties below are those the design is meant to have, by reduction to the proofs for Janus, whose hidden KEM (§ 5.2–5.3) is the same.

| Property | Notion | Assumptions |
|---|---|---|
| Confidentiality and indistinguishability of the whole file from random | IND$ | MLWE **or** gap-DH; Elligator 2 statistical; HKDF, HMAC, ChaCha20-Poly1305 and SHA3 as usual; random oracles |
| Integrity | INT-CTXT: no byte can be modified | HMAC-SHA-256, ChaCha20-Poly1305 |
| Active confidentiality | IND-CCA (strict, because the file has a single tag and every byte is authenticated) | the above, plus IND-CCA of ML-KEM **or** gap-DH |
| Key commitment | all recipients who open a file get the same `K`, since `T` is keyed by `K` | collision resistance of HMAC-SHA-256 |
| File size | leaks exactly what PADME leaks of `H(N) + c(L+1)` | none |

Known limitations:
- **No sender authentication.** Every recipient holds `K`, so any recipient can build another valid file for the other recipients. Sign the plaintext separately if this matters.
- **No hidden face and no deniability.** Someone who holds the credential and is forced to open the file proves what it contains. Use Janus for deniability.
- **Size.** Mercure files are small; a file of a few kilobytes is far smaller than any Janus file, so the size alone suggests the tool (but nothing else does).
- Implementations in languages without constant-time guarantees are for interoperability, not for protecting real secrets.

## 10. Test vectors

`mercure-rs/vecteurs/manifeste.json` lists one entry per file:

| Field | Meaning |
|---|---|
| `format`, `clair`, `graines` (top level) | free-text reminders, in French, of the format and of the plaintext and seed rules below |
| `nom` | vector name |
| `fichier`, `taille`, `sha256_fichier` | file name, size, SHA-256 |
| `emplacements` | `N` |
| `ouverture.type` | `mot_de_passe` (password, in `valeur`) or `identites` (each seed in `chacune_ouvre` opens the file) |
| `clair_longueur`, `sha256_clair` | plaintext length and SHA-256 |

Plaintext: byte `k` = `(31·k + 7) mod 256`. Seeds: recipient `i` (from 0) has the seed of 32 bytes equal to `i + 1` (the same identities as in the Janus vectors). The password of the password vector is `mercure`.

| Name | Size | N | Opened by | Plaintext length |
|---|---|---|---|---|
| `vide` | 1787 | 1 | seed 0 | 0 |
| `une-cle` | 1754 | 1 | seed 0 | 13 |
| `mot-de-passe` | 1776 | 1 | password | 13 |
| `deux-cles` | 3534 | 2 | seeds 0, 1 | 100 |
| `trois-cles` | 7779 | 4 | seeds 0, 1, 2 | 1000 |
| `huit-cles` | 14641 | 8 | seeds 0 to 7 | 1000 |
| `un-bloc-exact` | 69556 | 1 | seed 0 | 65 536 |
| `deux-blocs` | 69610 | 1 | seed 0 | 65 537 |

An implementation MUST open every vector with every listed credential, MUST fail on each with a foreign identity (for instance the seed of 32 bytes equal to 0xEE) and with a wrong password, MUST fail on any file that differs from a vector in any byte, and its own files MUST open with the reference implementation.

`mercure-rs/vecteurs/cles.json` has the same content as Janus's `cles.json`: for three seeds, the expected identity string, public-key string and SHA-256 of the 1216-byte public key.

An implementation MUST also refuse the Janus v1 test vectors with their own credentials (they have different labels, a different layout and a different tag).
