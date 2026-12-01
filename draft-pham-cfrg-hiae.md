---
title: "The HiAE Authenticated Encryption Algorithm"
abbrev: "HiAE"
docname: draft-pham-cfrg-hiae-latest
category: std

ipr: trust200902
keyword:
  - AEAD
  - AES
  - stream cipher
  - Message Authentication Code (MAC)
# workgroup: Crypto Forum
submissionType: IETF

stand_alone: yes
smart_quotes: yes
pi: [toc, sortrefs, symrefs]

author:
 -
    ins: F. Denis
    name: Frank Denis
    organization: Fastly Inc.
    email: fde@00f.net
 -
    ins: P. Pham
    name: Phuong Pham
    organization: Huawei
    email: pham.phuong@huawei.com
 -
    ins: L. Prabel
    name: Lucas Prabel
    organization: Huawei
    email: lucas.prabel@huawei.com
 -
    ins: S. Sun
    name: Shuzhou Sun
    organization: Huawei
    email: sunshuzhou@huawei.com

normative:

  FIPS-AES:
    title: "Advanced Encryption Standard (AES)"
    rc: "Federal Information Processing Standards Publication 197, Update 1"
    seriesinfo:
      DOI: 10.6028/NIST.FIPS.197-upd1
    target: https://doi.org/10.6028/NIST.FIPS.197-upd1
    author:
      -
        org: National Institute of Standards and Technology (NIST)
    date: 2023-05

informative:

  ROCCA-S:
    title: "An Ultra-High Throughput AES-Based Authenticated Encryption Scheme for 6G: Design and Implementation"
    rc: "Computer Security – ESORICS 2023"
    seriesinfo:
      DOI: 10.1007/978-3-031-50594-2_12
    author:
      -
        ins: R. Anand
        name: Ravi Anand
      -
        ins: S. Banik
        name: Subhadeep Banik
      -
        ins: A. Caforio
        name: Andrea Caforio
      -
        ins: K. Fukushima
        name: Kazuhide Fukushima
      -
        ins: T. Isobe
        name: Takanori Isobe
      -
        ins: S. Kiyomoto
        name: Shisaku Kiyomoto
      -
        ins: F. Liu
        name: Fukang Liu
      -
        ins: Y. Nakano
        name: Yuto Nakano
      -
        ins: K. Sakamoto
        name: Kosei Sakamoto
      -
        ins: N. Takeuchi
        name: Nobuyuki Takeuchi
    date: 2024
  SNOW-V:
    title: "A new SNOW stream cipher called SNOW-V"
    rc: "IACR Transactions on Symmetric Cryptology, 2019(3)"
    seriesinfo:
      DOI: 10.13154/tosc.v2019.i3.1-42
    author:
      -
        ins: P. Ekdahl
        name: Patrik Ekdahl
        org: Ericsson Research
      -
        ins: T. Johansson
        name: Thomas Johansson
        org: Lund University
      -
        ins: A. Maximov
        name: Alexander Maximov
        org: Ericsson Research
      -
        ins: J. Yang
        name: Jing Yang
        org: Ericsson Research
    date: 2019
  AES-NI:
    title: "Intel Advanced Encryption Standard (AES) New Instructions Set"
    target: https://www.intel.com/content/dam/doc/white-paper/advanced-encryption-standard-new-instructions-set-paper.pdf
    author:
      -
        ins: S. Gueron
        name: Shay Gueron
        org: Intel Corporation
    date: 2010
  HiAE:
    title: "HiAE: A High-Throughput Authenticated Encryption Algorithm for Cross-Platform Efficiency"
    rc: "Cryptology ePrint Archive, Paper 2025/377"
    target: https://eprint.iacr.org/2025/377
    author:
      -
        ins: H. Chen
        name: Han Chen
        org: Huawei International Pte., Ltd.
      -
        ins: T. Huang
        name: Tao Huang
        org: Huawei International Pte., Ltd.
      -
        ins: P. Pham
        name: Phuong Pham
        org: Huawei International Pte., Ltd.
      -
        ins: S. Wu
        name: Shuang Wu
        org: Huawei International Pte., Ltd.
    date: 2025
  HiAE-Clarification:
    title: "HiAE Remains Secure in Its Intended Model: A Clarification of Claimed Attacks"
    rc: "Cryptology ePrint Archive, Paper 2025/1235"
    target: https://eprint.iacr.org/2025/1235
    author:
      -
        ins: H. Chen
        name: Han Chen
        org: Huawei International Pte., Ltd.
      -
        ins: T. Huang
        name: Tao Huang
        org: Huawei International Pte., Ltd.
      -
        ins: P. Pham
        name: Phuong Pham
        org: Huawei International Pte., Ltd.
      -
        ins: S. Wu
        name: Shuang Wu
        org: Huawei International Pte., Ltd.
    date: 2025

--- abstract

This document describes HiAE, a high-throughput authenticated encryption with associated data (AEAD) algorithm.
It targets next-generation wireless systems (6G) and high-speed data transmission applications.
This document also specifies its use as a stream cipher and a message authentication code (MAC).

--- middle

# Introduction

The evolution of wireless networks toward 6G, alongside the growing demands of cloud service providers and CDN operators, requires cryptographic algorithms capable of delivering unprecedented throughput while maintaining strong security guarantees. Current high-performance authenticated encryption schemes achieve impressive speeds by leveraging platform-specific SIMD instructions, particularly AES-NI on x86 architectures {{AES-NI}}. Notable examples include AEGIS {{!I-D.irtf-cfrg-aegis-aead}}, SNOW-V {{SNOW-V}}, and Rocca-S {{ROCCA-S}}.

While these platform-specific optimizations deliver high performance on their target architectures, they create a significant performance disparity across different hardware platforms. These algorithms excel on x86 processors equipped with AES-NI but exhibit substantially degraded performance on ARM architectures that implement SIMD functionality through NEON instructions. This inconsistency poses a critical challenge for modern network deployments where ARM processors dominate mobile devices, edge computing nodes, and increasingly, data center environments.

The architectural differences between x86 and ARM extend beyond instruction set variations. They encompass fundamental distinctions in how AES round functions are implemented in hardware, pipeline structures, and memory subsystems. These differences mean that algorithms optimized for one architecture may inadvertently create bottlenecks on another, resulting in unpredictable performance characteristics across heterogeneous deployments.

The transition to 6G networks amplifies these challenges. Next-generation wireless systems will rely heavily on software-defined networking (SDN) and cloud radio access networks (Cloud RAN), requiring cryptographic algorithms that perform consistently across diverse hardware platforms. The stringent latency requirements and massive data rates anticipated for 6G, potentially exceeding 1 Tbps, demand encryption schemes that can leverage the full capabilities of both x86 and ARM architectures without compromise.

This document presents HiAE (High-throughput Authenticated Encryption), an authenticated encryption algorithm explicitly designed to address these cross-platform performance challenges. Through careful algorithmic design, HiAE delivers high performance on both x86 and ARM architectures by efficiently utilizing the capabilities of each platform without being overly dependent on architecture-specific features.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

Throughout this document, "byte" refers to an 8-bit sequence.

Basic operations:

- `{}`: an empty bit array.
- `{ 0 }`: a single zero byte (8 zero bits).
- `|x|`: the length of `x` in bits.
- `a ^ b`: the bitwise exclusive OR operation between `a` and `b`.
- `a || b`: the concatenation of `a` and `b`.
- `a mod b`: the remainder obtained when dividing `a` (the dividend) by `b` (the divisor) using Euclidean division.

Data manipulation:

- `LE64(x)`: returns the little-endian encoding of unsigned 64-bit integer `x`.
- `Zeros(n)`: returns an `n`-bit array containing only zero bits.
- `ZeroPad(x, n)`: returns `x` after appending zeros until its length is a multiple of `n` bits. No padding is added if the length of `x` is already a multiple of `n`, including when `x` is empty.
- `Truncate(x, n)`: returns the first `n` bits of `x`.
- `Tail(x, n)`: returns the last `n` bits of `x`. `Tail(x, 0)` returns `{}`.
- `Split(x, n)`: returns `x` split into `n`-bit blocks, ignoring partial blocks.
- `Rotl40(x)`: returns the 128-bit block `x`, interpreted as a little-endian integer, rotated left by 40 bits. Byte `i` of the result is byte `(i - 5) mod 16` of `x`.

Cryptographic operations:

- `AESL(x)`: A single AES round function without key addition. Given a 128-bit AES state `x`, this function applies the following AES transformations in sequence:
  1. SubBytes: Apply the AES S-box to each byte
  2. ShiftRows: Cyclically shift the rows of the state
  3. MixColumns: Mix the columns of the state

  Formally: `AESL(x) = MixColumns(ShiftRows(SubBytes(x)))`

  These transformations are as specified in Section 5 of {{FIPS-AES}}. This is NOT the full AES encryption algorithm. It is a single round without the AddRoundKey operation (equivalent to using a zero round key). A test vector for this function is provided in the Test Vectors section.

  While Intel AES-NI and ARM NEON provide instructions with similar purposes (such as `_mm_aesenc_si128` on Intel and `vaesmcq_u8(vaeseq_u8(...))` on ARM), these instructions are not directly interchangeable at the API and code-generation levels. The architectural differences in how AES round functions are exposed and optimized require platform-specific implementation strategies, as detailed in the Implementation Considerations section.

Control flow and comparison:

- `Repeat(n, F)`: `n` sequential evaluations of `F`.
- `CtEq(a, b)`: compares `a` and `b` in constant time. Returns `True` for an exact match and `False` otherwise.

AES blocks:

- `Si`: the `i`-th AES block of the current state.
- `S'i`: the `i`-th AES block of the next state.
- `{Si, ...Sj}`: the vector of the `i`-th AES block of the current state to the `j`-th block of the current state.
- `C0`: an AES block built from the following bytes in hexadecimal format: `{ 0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34 }`.
- `C1`: an AES block built from the following bytes in hexadecimal format: `{ 0x4a, 0x40, 0x93, 0x82, 0x22, 0x99, 0xf3, 0x1d, 0x00, 0x82, 0xef, 0xa9, 0x8e, 0xc4, 0xe6, 0xc8 }`.
- `ZERO`: an AES block of all zeros (128 zero bits).

The constants C0 and C1 are domain separation constants derived from the fractional parts of π and e, respectively.

Input and output values:

- `key`: the encryption key (256 bits).
- `nonce`: the public nonce (128 bits).
- `ad`: the associated data.
- `msg`: the plaintext.
- `ct`: the ciphertext.
- `tag`: the authentication tag (128 bits).

# The HiAE Algorithm

This section provides the complete specification of HiAE. The algorithm operates on a 2048-bit internal state organized as sixteen 128-bit blocks, combining AES round functions with an efficient update mechanism to achieve both high security and cross-platform performance.

## Algorithm Parameters

HiAE maintains a 2048-bit state organized as sixteen 128-bit blocks denoted `{S0, S1, S2, ..., S15}`. Each block Si represents a 128-bit AES state that can be processed independently by AES round functions. This large state size provides security margins while enabling efficient parallel processing on modern architectures.

The parameters for this algorithm, as defined in {{Section 4 of !RFC5116}}, are:

- `K_LEN` (key length) is 32 bytes (256 bits).
- `P_MAX` (maximum length of the plaintext) is 2<sup>61</sup> - 1 bytes (2<sup>64</sup> - 8 bits).
- `A_MAX` (maximum length of the associated data) is 2<sup>61</sup> - 1 bytes (2<sup>64</sup> - 8 bits).
- `N_MIN` (minimum nonce length) = `N_MAX` (maximum nonce length) = 16 bytes (128 bits).
- `C_MAX` (maximum ciphertext length, including the tag) is `P_MAX` + 16 bytes. In bits, this limit is (2<sup>64</sup> - 8) + 128.

Distinct associated data inputs, as described in {{Section 3 of !RFC5116}}, MUST be unambiguously encoded as a single input.
It is up to the application to create a structure in the associated data input if needed.

## Authenticated Encryption

~~~ pseudocode
Encrypt(msg, ad, key, nonce)
~~~

The `Encrypt` function encrypts a message and returns the ciphertext along with an authentication tag that verifies the authenticity of the message and associated data, if provided.

Security:

- For a given key, the nonce MUST NOT be reused under any circumstances; doing so allows an attacker to recover the internal state.
- The key MUST be randomly chosen from a uniform distribution.

Inputs:

- `msg`: the message to be encrypted (length MUST be less than or equal to `P_MAX`).
- `ad`: the associated data to authenticate (length MUST be less than or equal to `A_MAX`).
- `key`: the encryption key.
- `nonce`: the public nonce.

Outputs:

- `ct`: the ciphertext.
- `tag`: the authentication tag.

Steps:

~~~ pseudocode
Init(key, nonce)

ct = {}

ad_blocks = Split(ZeroPad(ad, 128), 128)
for ai in ad_blocks:
    Absorb(ai)

msg_blocks = Split(ZeroPad(msg, 128), 128)
for mi in msg_blocks:
    ct = ct || Enc(mi)

tag = Finalize(|ad|, |msg|)
ct = Truncate(ct, |msg|)

return (ct, tag)
~~~

## Authenticated Decryption

~~~ pseudocode
Decrypt(ct, tag, ad, key, nonce)
~~~

The `Decrypt` function decrypts a ciphertext, verifies that the authentication tag is correct, and returns the message on success or an error if tag verification fails.

Security:

- If tag verification fails, the decrypted message and incorrect authentication tag MUST NOT be given as output. The decrypted message MUST be overwritten with zeros before the function returns.
- The comparison of the input `tag` with the `expected_tag` MUST be done in constant time.

Inputs:

- `ct`: the ciphertext to decrypt (length MUST be less than or equal to `P_MAX`).
- `tag`: the authentication tag.
- `ad`: the associated data to authenticate (length MUST be less than or equal to `A_MAX`).
- `key`: the encryption key.
- `nonce`: the public nonce.

Outputs:

- Either the decrypted message `msg` or an error indicating that the authentication tag is invalid for the given inputs.

Steps:

~~~ pseudocode
Init(key, nonce)

msg = {}

ad_blocks = Split(ZeroPad(ad, 128), 128)
for ai in ad_blocks:
    Absorb(ai)

ct_blocks = Split(ct, 128)
cn = Tail(ct, |ct| mod 128)

for ci in ct_blocks:
    msg = msg || Dec(ci)

if cn is not empty:
    msg = msg || DecPartial(cn)

expected_tag = Finalize(|ad|, |msg|)

if CtEq(tag, expected_tag) is False:
    erase msg
    erase expected_tag
    return "verification failed" error
else:
    return msg
~~~

## Core Functions

The following sections describe the fundamental operations that form the building blocks of HiAE. These functions manipulate the 2048-bit state to provide confusion, diffusion, and the absorption of input data.

### The State Rotation Function

~~~ pseudocode
Rol()
~~~

The `Rol` function provides diffusion by rotating the sixteen 128-bit blocks of the state one position to the left. This ensures that local changes propagate throughout the entire state over multiple rounds.

Modifies:

- `{S0, ...S15}`: the state.

Steps:

~~~ pseudocode
  t = S0
 S0 = S1
 S1 = S2
 S2 = S3
 S3 = S4
 S4 = S5
 S5 = S6
 S6 = S7
 S7 = S8
 S8 = S9
 S9 = S10
S10 = S11
S11 = S12
S12 = S13
S13 = S14
S14 = S15
S15 = t
~~~

### The State Update Functions

The state update functions form the cryptographic core of HiAE. They combine the AESL transformation with XOR operations and state rotation to achieve both security and efficiency.

#### The Update Function

~~~ pseudocode
Update(xi)
~~~

The `Update` function is the core of the HiAE algorithm.
It updates the state `{S0, ...S15}` using a 128-bit value.

Inputs:

- `xi`: the 128-bit block to be absorbed.

Modifies:

- `{S0, ...S15}`: the state.

Steps:

~~~ pseudocode
  t = AESL(S0 ^ S1) ^ xi
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ xi
S13 = S13 ^ xi

Rol()
~~~

#### The UpdateEnc Function

~~~ pseudocode
UpdateEnc(mi)
~~~

The `UpdateEnc` function extends the basic `Update` function to provide encryption.

It absorbs a plaintext block while simultaneously generating the corresponding ciphertext block through an additional XOR with `Rotl40(S9)`.

Inputs:

- `mi`: a 128-bit block to be encrypted.

Outputs:

- `ci`: the encrypted 128-bit block.

Modifies:

- `{S0, ...S15}`: the state.

Steps:

~~~ pseudocode
  t = AESL(S0 ^ S1) ^ mi
 ci = t ^ Rotl40(S9)
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ mi
S13 = S13 ^ mi

Rol()

return ci
~~~

#### The UpdateDec Function

~~~ pseudocode
UpdateDec(ci)
~~~

The `UpdateDec` function provides the inverse operation of `UpdateEnc`. It processes a ciphertext block to recover the plaintext while maintaining the same state update pattern, ensuring that encryption and decryption produce identical internal states.

Inputs:

- `ci`: a 128-bit block to be decrypted.

Outputs:

- `mi`: the decrypted 128-bit block.

Modifies:

- `{S0, ...S15}`: the state.

Steps:

~~~ pseudocode
  t = ci ^ Rotl40(S9)
 mi = AESL(S0 ^ S1) ^ t
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ mi
S13 = S13 ^ mi

Rol()

return mi
~~~

#### The Diffuse Function

~~~ pseudocode
Diffuse(x0, x1)
~~~

The `Diffuse` function ensures full state mixing by performing 32 consecutive update operations, alternating between two input values. This function is critical for security during initialization and finalization phases, guaranteeing that every bit of the key and nonce influences the entire state, and that the authentication tag depends on all state bits.

Inputs:

- `x0`: a 128-bit input value for even-numbered updates (updates 0, 2, 4, ..., 30).
- `x1`: a 128-bit input value for odd-numbered updates (updates 1, 3, 5, ..., 31).

Modifies:

- `{S0, ...S15}`: the state.

Steps:

~~~ pseudocode
Repeat(16,
  Update(x0)
  Update(x1)
)
~~~

## Initialization and Processing Functions

The following functions implement the high-level operations of HiAE: initialization, data absorption, encryption/decryption, and finalization.

### The Init Function

~~~ pseudocode
Init(key, nonce)
~~~

The `Init` function constructs the initial state `{S0, ...S15}` from the encryption key and nonce. The initialization process carefully distributes key material across the state and applies the Diffuse function to ensure all state bits are cryptographically mixed before processing begins.

Inputs:

- `key`: the encryption key.
- `nonce`: the public nonce.

Defines:

- `{S0, ...S15}`: the initial state.

Steps:

~~~ pseudocode
k0, k1 = Split(key, 128)

 S0 = C0
 S1 = k0
 S2 = C0
 S3 = nonce
 S4 = ZERO
 S5 = k0
 S6 = ZERO
 S7 = C1
 S8 = k1
 S9 = ZERO
S10 = nonce ^ k1
S11 = C0
S12 = C1
S13 = k1
S14 = ZERO
S15 = C0 ^ C1

Diffuse(k0, k1)
~~~

### The Absorb Function

~~~ pseudocode
Absorb(ai)
~~~

The `Absorb` function processes associated data by incorporating 128-bit blocks into the internal state. This function is used exclusively for authenticated data that should influence the authentication tag but not produce ciphertext output.

Inputs:

- `ai`: the 128-bit input block.

Steps:

~~~ pseudocode
Update(ai)
~~~

### The Enc Function

~~~ pseudocode
Enc(mi)
~~~

The `Enc` function encrypts a single 128-bit plaintext block. It serves as a simple wrapper around `UpdateEnc`, providing a clean interface for the block-by-block encryption process.

Inputs:

- `mi`: the 128-bit input block.

Outputs:

- `ci`: the 128-bit encrypted block.

Steps:

~~~ pseudocode
ci = UpdateEnc(mi)
return ci
~~~

### The Dec Function

~~~ pseudocode
Dec(ci)
~~~

The `Dec` function decrypts a single 128-bit ciphertext block. Like `Enc`, it provides a clean interface by wrapping the `UpdateDec` function.

Inputs:

- `ci`: the 128-bit encrypted block.

Outputs:

- `mi`: the 128-bit decrypted block.

Steps:

~~~ pseudocode
mi = UpdateDec(ci)
return mi
~~~

### The DecPartial Function

~~~ pseudocode
DecPartial(cn)
~~~

The `DecPartial` function handles the special case of decrypting a partial block at the end of a ciphertext. This function carefully reconstructs the keystream to decrypt blocks smaller than 128 bits while maintaining the same state evolution as encryption.

Inputs:

- `cn`: a non-empty final ciphertext block shorter than 128 bits.

Outputs:

- `mn`: the decryption of `cn`.

Steps:

~~~ pseudocode
# Step 1: Recover the keystream that would encrypt a full zero block
ks = AESL(S0 ^ S1) ^ ZeroPad(cn, 128) ^ Rotl40(S9)

# Step 2: Construct a full 128-bit ciphertext block
# by appending the appropriate keystream bits
ci = cn || Tail(ks, 128 - |cn|)

# Step 3: Decrypt the full block using standard UpdateDec
mi = UpdateDec(ci)

# Step 4: Extract only the decrypted bytes corresponding to the partial input
mn = Truncate(mi, |cn|)

return mn
~~~

### The Finalize Function

~~~ pseudocode
Finalize(ad_len_bits, msg_len_bits)
~~~

The `Finalize` function completes the authentication process by generating a 128-bit tag. It incorporates the lengths of both the associated data and message (each encoded as 8 bytes in little-endian format), applies the Diffuse function for final mixing, and combines all state blocks to produce the authentication tag.

Inputs:

- `ad_len_bits`: the length of the associated data in bits.
- `msg_len_bits`: the length of the message in bits.

Outputs:

- `tag`: the authentication tag.

Steps:

~~~ pseudocode
t = LE64(ad_len_bits) || LE64(msg_len_bits)
Diffuse(t, t)

tag = S0 ^ S1 ^ S2 ^ S3 ^ S4 ^ S5 ^ S6 ^ S7 ^
      S8 ^ S9 ^ S10 ^ S11 ^ S12 ^ S13 ^ S14 ^ S15

return tag
~~~

# Encoding (ct, tag) Tuples

Applications MAY keep the ciphertext and the authentication tag in distinct structures or encode both as a single string.

In the latter case, the tag MUST immediately follow the ciphertext:

~~~ pseudocode
combined_ct = ct || tag
~~~

The length of `combined_ct` MUST be less than or equal to `C_MAX`.

# Alternative Operating Modes

While HiAE is primarily designed as an authenticated encryption algorithm, its flexible structure allows it to operate in two additional modes: as a stream cipher for keystream generation and as a message authentication code (MAC) for data authentication without encryption.

## HiAE as a Stream Cipher

The stream cipher mode of HiAE generates a keystream by encrypting an all-zero message.

~~~ pseudocode
Stream(len, key, nonce)
~~~

The `Stream` function expands a key and an optional nonce into a variable-length keystream.

Security:

- When the nonce is fixed (including when using the default all-zeros nonce), a distinct key MUST be used for each invocation to maintain security.

Inputs:

- `len`: the length of the keystream to generate in bits.
- `key`: the HiAE key.
- `nonce`: the HiAE nonce. If unspecified, it is set to `N_MAX` zero bytes.

Outputs:

- `stream`: the keystream.

Steps:

~~~ pseudocode
if nonce is unspecified:
    nonce = Zeros(128)

if len == 0:
    return {}
else:
    stream, tag = Encrypt(Zeros(len), {}, key, nonce)
    return stream
~~~

This is equivalent to encrypting a message of `len` zero bits without associated data and discarding the authentication tag.

Instead of relying on the generic `Encrypt` function, implementations can omit the `Finalize` function.

After initialization, the `Update` function is called with constant parameters, allowing further optimizations.

## HiAE as a Message Authentication Code

In MAC mode, HiAE processes input data without generating ciphertext, producing only an authentication tag. This mode is useful when data authenticity is required without confidentiality.

Note: Implementations of the `Encrypt` and `Decrypt` functions are not required to support MAC-only mode. This is an optional feature that can be implemented separately.

~~~ pseudocode
Mac(data, key, nonce)
~~~

Security:

- This is the only function that allows the reuse of `(key, nonce)` pairs with different inputs.
- HiAE-based MAC functions MUST NOT be used as hash functions: if the key is known, inputs causing state collisions can easily be crafted.
- Unlike hash-based MACs, tags MUST NOT be used for key derivation as there is no guarantee that they are uniformly random.

Inputs:

- `data`: the input data to authenticate (length MUST be less than or equal to `A_MAX`).
- `key`: the secret key.
- `nonce`: the public nonce.

Outputs:

- `tag`: the authentication tag.


Steps:

~~~ pseudocode
Init(key, nonce)

data_blocks = Split(ZeroPad(data, 128), 128)
for di in data_blocks:
    Absorb(di)

tag = Finalize(|data|, 0)

return tag
~~~

# Security Considerations

## Classic Setting

HiAE provides 256-bit security against key recovery and state recovery attacks, along with 128-bit security for integrity against forgery attempts.

Usage constraints:

- Tag truncation is not allowed. Implementations MUST use the full 128-bit authentication tag.
- A single key MUST NOT be used to protect more than 2<sup>64</sup> messages.
- When HiAE is used for encryption, a nonce MUST only be used once for a given key.

It is important to note that the encryption security assumes the attacker cannot successfully forge messages through repeated trials {{HiAE-Clarification}}.

Rotating `S9` with `Rotl40` in the keystream function breaks AES column alignment across steps, preventing low-weight linear trails and keystream biases.

Finally, HiAE is assumed to be secure against key-committing attacks at the birthday bound security level (64 bits), but it is not secure in the context-committing setting.

## Quantum Setting

HiAE targets a security strength of 128 bits against key recovery attacks and forgery attacks in the quantum setting. Security is not claimed against online superposition queries to cryptographic oracles, as such attacks are highly impractical in real-world applications.

## Attack Considerations

HiAE is assumed to be secure against the following attacks:

1. Key-Recovery Attack: 256-bit security against key recovery attacks.
2. Differential Attack: 256-bit security against differential attacks in the initialization phase.
3. Forgery Attack: 128-bit security against forgery attacks.
4. Integral Attack: Secure against integral attacks.
5. State-Recovery Attack:
    * Guess-and-Determine Attack: The time complexity of the guess-and-determine attack cannot be lower than 2<sup>256</sup>.
    * Algebraic Attack: The system of equations to recover HiAE states cannot be solved with time complexity lower than 2<sup>256</sup>.
6. Linear Bias: Mitigated by the `Rotl40(S9)` keystream rotation, which breaks AES column alignment across steps.
7. Key-Committing Attacks: Secure in the FROB, CMT-1, and CMT-2 models at the birthday bound security level.
8. Context-Committing Attacks: Security is not claimed in the CMT-3 model.

The original cryptanalysis can be found in the paper {{HiAE}}.

# Implementation Considerations

HiAE is designed to balance the performance of XOR and AES instructions across both ARM and x86 architectures while being optimized to push performance to its limits. The algorithm's XAXX structure enables platform-specific optimizations by exploiting the fundamental differences in how ARM and Intel processors implement AES round functions.

## State Rotation Optimization

Instead of performing physical rotations with the `Rol()` function, implementations can use a cycling index (offset) approach to avoid copying the entire 2048-bit state on every rotation. This optimization provides significant performance improvements across all platforms.

### Cycling Index Approach

The standard `Rol()` function requires copying all sixteen 128-bit blocks:

~~~ pseudocode
  t = S0
 S0 = S1
 S1 = S2
 ...
S15 = t
~~~

This approach copies 2048 bits of data on every rotation. An optimized implementation can instead:

1. Keep the state blocks in fixed array positions
2. Maintain an `offset` variable tracking the logical position of S0
3. Map logical state block Si to physical position `(i + offset) mod 16`
4. Replace the entire `Rol()` operation with: `offset = (offset + 1) mod 16`

### State Access Pattern

With this optimization, the logical-to-physical state block mapping becomes:

- Logical `S0` maps to physical position `offset mod 16`
- Logical `S3` maps to physical position `(3 + offset) mod 16`
- Logical `S9` maps to physical position `(9 + offset) mod 16`
- Logical `S13` maps to physical position `(13 + offset) mod 16`

This approach is mathematically equivalent to the specification but eliminates the expensive memory operations associated with state rotation. Since `Rol()` is called in every `Update()`, `UpdateEnc()`, and `UpdateDec()` operation, this optimization provides substantial performance benefits during encryption and decryption operations.

### Batch Processing Optimization

Since the offset cycles back to zero every 16 operations (`offset mod 16`), implementations may benefit from processing data in batches of 16 blocks. After processing 16 consecutive input blocks, the logical state mapping returns to its original configuration, which can simplify implementation and potentially enable further optimizations such as loop unrolling or vectorization of the batch processing logic.

When the offset is aligned to zero at the start of a batch, implementations can hardcode the specific offset values for each operation within the unrolled batch processing function, eliminating the need for modular arithmetic during the inner loop and providing additional performance benefits.

## Platform-Specific Optimizations

The key to HiAE's cross-platform efficiency lies in understanding how different architectures implement AES operations.

The following optimizations leverage architectural differences between ARM and Intel processors to maximize HiAE's performance while maintaining cryptographic correctness.

### ARM NEON Optimizations

ARM processors with NEON SIMD extensions can efficiently compute `AESL(x^y)` and (with SHA3 extensions) three-way XOR operations. For convenience, the following additional primitives can be defined:

- `XAESL(x, y)`: Computes `AESL(x^y)` in a single fused operation (assembly instruction `AESE ∘ AESMC`, or equivalently C intrinsic `vaesmcq_u8(vaeseq_u8(x, y))`)
- `XOR3(x, y, z)`: Computes `x^y^z` in a single three-way XOR instruction (assembly instruction `EOR3`, or equivalently C intrinsic `veor3q_u8(x, y, z)`)
- `Rotl40(x)`: Computes the 5-byte left rotation in a single instruction (assembly instruction `EXT`, or equivalently C intrinsic `vextq_u8(x, x, 11)`)

#### ARM-Optimized Update Function

Original implementation:

~~~ pseudocode
Update(xi)
  t = AESL(S0 ^ S1) ^ xi
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ xi
S13 = S13 ^ xi
Rol()
~~~

ARM-optimized implementation:

~~~ pseudocode
Update_ARM(xi)
  t = XAESL(S0, S1) ^ xi
 S0 = AESL(S13) ^ t
 S3 = S3 ^ xi
S13 = S13 ^ xi
Rol()
~~~

#### ARM-Optimized UpdateEnc Function

Original implementation:

~~~ pseudocode
UpdateEnc(mi)
  t = AESL(S0 ^ S1) ^ mi
 ci = t ^ Rotl40(S9)
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ mi
S13 = S13 ^ mi
Rol()
return ci
~~~

ARM-optimized implementation:

~~~ pseudocode
UpdateEnc_ARM(mi)
  t = XAESL(S0, S1) ^ mi
 ci = t ^ Rotl40(S9)
 S0 = AESL(S13) ^ t
 S3 = S3 ^ mi
S13 = S13 ^ mi
Rol()
return ci
~~~

#### ARM-Optimized UpdateDec Function

Original implementation:

~~~ pseudocode
UpdateDec(ci)
  t = ci ^ Rotl40(S9)
 mi = AESL(S0 ^ S1) ^ t
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ mi
S13 = S13 ^ mi
Rol()
return mi
~~~

ARM-optimized implementation:

~~~ pseudocode
UpdateDec_ARM(ci)
  t = ci ^ Rotl40(S9)
 mi = XAESL(S0, S1) ^ t
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ mi
S13 = S13 ^ mi
Rol()
return mi
~~~

#### ARM-Optimized DecPartial Function

Original implementation:

~~~ pseudocode
DecPartial(cn)
ks = AESL(S0 ^ S1) ^ ZeroPad(cn, 128) ^ Rotl40(S9)
ci = cn || Tail(ks, 128 - |cn|)
mi = UpdateDec(ci)
mn = Truncate(mi, |cn|)
return mn
~~~

ARM-optimized implementation:

~~~ pseudocode
DecPartial_ARM(cn)
ks = XOR3(XAESL(S0, S1), ZeroPad(cn, 128), Rotl40(S9))
ci = cn || Tail(ks, 128 - |cn|)
mi = UpdateDec_ARM(ci)
mn = Truncate(mi, |cn|)
return mn
~~~

### Intel AES-NI Optimizations

Intel processors with AES-NI can efficiently compute `AESL(y)^z` patterns. We can define the following additional functions:

- `AESLX(y, z)`: Computes `AESL(y) ^ z` using a single instruction (assembly instruction `AESENC`, or equivalently C intrinsic `_mm_aesenc_si128(y, z)`)
- `Rotl40(x)`: Computes the 5-byte left rotation in a single instruction (assembly instruction `PALIGNR`, or equivalently C intrinsic `_mm_alignr_epi8(x, x, 11)`)

#### Intel-Optimized Update Function

Original implementation:

~~~ pseudocode
Update(xi)
  t = AESL(S0 ^ S1) ^ xi
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ xi
S13 = S13 ^ xi
Rol()
~~~

Intel-optimized implementation:

~~~ pseudocode
Update_Intel(xi)
  t = AESLX(S0 ^ S1, xi)
 S0 = AESLX(S13, t)
 S3 =  S3 ^ xi
S13 = S13 ^ xi
Rol()
~~~

#### Intel-Optimized UpdateEnc Function

Original implementation:

~~~ pseudocode
UpdateEnc(mi)
  t = AESL(S0 ^ S1) ^ mi
 ci = t ^ Rotl40(S9)
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ mi
S13 = S13 ^ mi
Rol()
return ci
~~~

Intel-optimized implementation:

~~~ pseudocode
UpdateEnc_Intel(mi)
  r = Rotl40(S9)
 ci = AESLX(S0 ^ S1, mi ^ r)
  t = ci ^ r
 S0 = AESLX(S13, t)
 S3 =  S3 ^ mi
S13 = S13 ^ mi
Rol()
return ci
~~~

#### Intel-Optimized UpdateDec Function

Original implementation:

~~~ pseudocode
UpdateDec(ci)
  t = ci ^ Rotl40(S9)
 mi = AESL(S0 ^ S1) ^ t
 S0 = AESL(S13) ^ t
 S3 =  S3 ^ mi
S13 = S13 ^ mi
Rol()
return mi
~~~

Intel-optimized implementation:

~~~ pseudocode
UpdateDec_Intel(ci)
  t = ci ^ Rotl40(S9)
 mi = AESLX(S0 ^ S1, t)
 S0 = AESLX(S13, t)
 S3 =  S3 ^ mi
S13 = S13 ^ mi
Rol()
return mi
~~~

#### Intel-Optimized DecPartial Function

Original implementation:

~~~ pseudocode
DecPartial(cn)
ks = AESL(S0 ^ S1) ^ ZeroPad(cn, 128) ^ Rotl40(S9)
ci = cn || Tail(ks, 128 - |cn|)
mi = UpdateDec(ci)
mn = Truncate(mi, |cn|)
return mn
~~~

Intel-optimized implementation:

~~~ pseudocode
DecPartial_Intel(cn)
ks = AESLX(S0 ^ S1, ZeroPad(cn, 128) ^ Rotl40(S9))
ci = cn || Tail(ks, 128 - |cn|)
mi = UpdateDec_Intel(ci)
mn = Truncate(mi, |cn|)
return mn
~~~

## Decryption Performance

It is expected that HiAE decryption will be slower than encryption due to inherent data dependencies in the algorithm. While encryption can process keystream generation and state updates in parallel, decryption must first recover the plaintext before performing any state updates. This sequential dependency chain is a consequence of HiAE's design, which incorporates plaintext into the internal state to provide strong authentication properties.

## Security Considerations for Implementations

The security of HiAE against timing and physical attacks is limited by the implementation of the underlying `AESL` function. Failure to implement `AESL` in a fashion safe against timing and physical attacks, such as differential power analysis, timing analysis, or fault injection attacks, may lead to leakage of secret key material or state information. The exact mitigations required for timing and physical attacks depend on the threat model in question.

When implementing the platform-specific optimizations described above, care must be taken to ensure that:

- All operations complete in constant time
- No secret-dependent memory accesses occur
- The optimization does not introduce timing variations based on input data

## Validation

A complete list of known implementations and integrations is available at https://github.com/hiae-aead/draft-pham-hiae, including reference implementations. A comprehensive comparison of HiAE's performance with other high-throughput authenticated encryption schemes on ARM and x86 architectures is also provided, demonstrating the effectiveness of these platform-specific optimizations.

# IANA Considerations

IANA is requested to register the following entry in the AEAD Algorithms Registry:

| Algorithm Name | ID  |
| -------------- | --- |
| `AEAD_HIAE`    |     |

--- back

# Test Vectors

## Test Vector 1 - Empty plaintext, no AD

~~~ test-vectors
key   : 4b7a9c3ef8d2165a0b3e5f8c9d4a7b1e
        2c5f8a9d3b6e4c7f0a1d2e5b8c9f4a7d

nonce : a5b8c2d9e3f4a7b1c8d5e9f2a3b6c7d8

ad    :

msg   :

ct    :

tag   : a25049aa37deea054de461d10ce7840b
~~~

## Test Vector 2 - Single block plaintext, no AD

~~~ test-vectors
key   : 2f8e4d7c3b9a5e1f8d2c6b4a9f3e7d5c
        1b8a6f4e3d2c9b5a8f7e6d4c3b2a1f9e

nonce : 7c3e9f5a1d8b4c6f2e9a5d7b3f8c1e4a

ad    :

msg   : 55f00fcc339669aa55f00fcc339669aa

ct    : 9f7212a396f6017cc97cee18c8afcea3

tag   : ed9e2edc8241c3184fc08972bd8e9952
~~~

## Test Vector 3 - Empty plaintext with AD

~~~ test-vectors
key   : 9f3e7d5c4b8a2f1e9d8c7b6a5f4e3d2c
        1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e

nonce : 3d8c7f2a5b9e4c1f8a6d3b7e5c2f9a4d

ad    : 394a5b6c7d8e9fb0c1d2e3f405162738
        495a6b7c8d9eafc0d1e2f30415263748

msg   :

ct    :

tag   : 7e19c04f68f5af633bf67529cfb5e5f4
~~~

## Test Vector 4 - Rate-aligned plaintext (256 bytes)

~~~ test-vectors
key   : 6c8f2d5a9e3b7f4c1d8a5e9f3c7b2d6a
        4f8e1c9b5d3a7e2f4c8b6d9a1e5f3c7d

nonce : 9a5c7e3f1b8d4a6c2e9f5b7d3a8c1e6f

ad    :

msg   : ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff
        ffffffffffffffffffffffffffffffff

ct    : b2dd721280cbe867297633b9d0886e51
        ce9e5e158a4c3fcb31372c53316a6218
        276eeb2236a99e65aa1f875f6b9a56b4
        d26c37ca94fffc5b3eb899392f349768
        d58ddbce262797c9ec4d6e0d899784ed
        6a127a18ad10e052ab8668be7c82e252
        3fc3f355b5d5c64f6cbdb48d734f76f2
        c1bca23816e63f9e9c7733db4bcc7da5
        41e3a92d7af205af6a32bbd9c3ccc688
        a46f6c7d718f2f0694dad96060810275
        a51b618a877b35a41c6841967c625032
        72c1bb33726baefe980361ebd1d0d8e0
        ede60d0243c36c9db160268ad00ca107
        ab0e6c23aadfbcf7716e191cdd80c3cd
        4a099db519a5fddfbfeb8e2fabc0245d
        85048f5511ee32a6ff270af379dc89e8

tag   : 4f42c3042cba3973153673156309dd69
~~~

## Test Vector 5 - Rate + 1 byte plaintext

~~~ test-vectors
key   : 3e9d6c5b4a8f7e2d1c9b8a7f6e5d4c3b
        2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d

nonce : 6f2e8a5c9b3d7f1e4a8c5b9d3f7e2a6c

ad    : 6778899aabbccddeef00112233445566

msg   : cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc339669aa55f00fcc339669aa55f00f
        cc

ct    : fcc852ecd11637c0ab1382975a7ae513
        75b21e5503e1e379ec1cb6ebc478e4ca
        3cfa2df41cf9a0c2588b4fe2a61e08cf
        65772af342f3874154713bc01517d87e
        229d8cfcd49481687d6d56bc7bd0bf2d
        7838f296337f393865fbac6aaac5685f
        845ab6f0eaeabcc2b72424daf76e7cb8
        4c244311dc57a7dbc5836826d25ccc29
        100ca27e2958bc1dfe8e8cd1de52099a
        2d27cd3e5880698b401b62de1d0d8b83
        b111ce3526eb4d40cea3ed9d5334e46c
        79e8545a0c4e249d03649d2f33410749
        066120166103bb32cf06f46aba4cff3d
        4098f1ea954a6d28bb6eea68f156a92d
        c92ea05a982631a647392b8e051365a4
        467ac5af0c7f382606c58fe772468359
        34

tag   : 61bac11505dd8bbf55e7fbb7489de7b0
~~~

## Test Vector 6 - Rate - 1 byte plaintext

~~~ test-vectors
key   : 8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d
        2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f

nonce : 4d8b2f6a9c3e7f5d1b8a4c6e9f3d5b7a

ad    :

msg   : 00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        000000000000000000000000000000

ct    : 85415e9c2e243e37abd96eaaac3025d0
        a84d3e0e96babce67c2e5b1239982612
        5460b0a5d796be5652160107fbc81769
        00a22309580d75f926fb230b0db98abc
        88517ce9cfee504e9100cefe1ab38710
        9c4272ccf029a789d73f3e1f1f0248d2
        a42492b22bf7a81a5c47c68550dc51f3
        cdc081859ae3fb86d5f066ff3b77af7d
        33e4e9ec0d17b9a9722ad0fd9a480c53
        6469d125a40277d0a04bace53f1f861b
        b8f6cadcedfc8135150b55e017ec36b7
        59a7407f41e72635158d957586b5edb9
        85901eb0f46d2b949ec57cd0960002d0
        7571fbeb83b5baeaeba3b13214cea2a3
        0c0070975e6e2889205b910dfe898d1b
        912f6d47237be10b1a54662429a1e7

tag   : 221dd1b69afb4e0c149e0a058e471a4a
~~~

## Test Vector 7 - Medium plaintext with AD

~~~ test-vectors
key   : 5d9c3b7a8f2e6d4c1b9a8f7e6d5c4b3a
        2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d7c

nonce : 8c5a7d3f9b1e6c4a2f8d5b9e3c7a1f6d

ad    : 95a6b7c8d9eafb0c1d2e3f5061728394
        a5b6c7d8e9fa0b1c2d3e4f60718293a4
        b5c6d7e8f90a1b2c3d4e5f708192a3b4
        c5d6e7f8091a2b3c4d5e6f8091a2b3c4

msg   : 32e14453e7a776781d4c4e2c3b23bca2
        441ee4213bc3df25021b5106c22c98e8
        a7b310142252c8dcff70a91d55cdc910
        3c1eccd9b5309ef21793a664e0d4b63c
        83530dcd1a6ad0feda6ff19153e9ee62
        0325c1cb979d7b32e54f41da3af1c169
        a24c47c1f6673e115f0cb73e8c507f15
        eedf155261962f2d175c9ba3832f4933
        fb330d28ad6aae787f12788706f45c92
        e72aea146959d2d4fa01869f7d072a7b
        f43b2e75265e1a000dde451b64658919
        e93143d2781955fb4ca2a38076ac9eb4
        9adc2b92b05f0ec7

ct    : aa0455f15376f488ba37554fe3070ed1
        55fe44ebaa73193174fbd2e372efc902
        ca6c305f458ead0017e1af4e6a83271f
        90e350df7c65074a0a239e7f8aa254b3
        9c72012738f00f60efe89e36791214e9
        df302fa93962554b6a0db0d4aad9ee76
        0e164b7e331ea05ccea0ac870c59ab73
        0226cb3fc9011a922c67ee7cc304a7d9
        b63fb185f05b3d6c4c2899e41f8bef9a
        2a83d2ef50d949647c419819880bee34
        8008a4e3e8a18d08995c6a8ef1d30ac4
        b0e6895f9f647b6bdb402074ae440041
        092055562485b80c

tag   : e93686b266c481196d44536eb51b5f2d
~~~

## Test Vector 8 - Single byte plaintext

~~~ test-vectors
key   : 7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e
        1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a

nonce : 2e7c9f5d3b8a4c6f1e9b5d7a3f8c2e4a

ad    :

msg   : ff

ct    : 3c

tag   : 3cf9020bd1cc59cc5f2f6ce19f7cbf68
~~~

## Test Vector 9 - Two blocks plaintext

~~~ test-vectors
key   : 4c8b7a9f3e5d2c6b1a8f9e7d6c5b4a3f
        2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b

nonce : 7e3c9a5f1d8b4e6c2a9f5d7b3e8c1a4f

ad    : c3d4e5f60718293a4b5c6d7e8fa0b1c2
        d3e4f5061728394a5b6c7d8e9fb0c1d2
        e3f405162738495a6b7c8d9eafc0d1e2

msg   : aa55f00fcc339669aa55f00fcc339669
        aa55f00fcc339669aa55f00fcc339669

ct    : e84ffe403b6a5b911d86b7eeedba7297
        8346c5bca093798f69daf5d3e5a00ea3

tag   : 7aea3fbce699ceb1d0737e0483217745
~~~

## Test Vector 10 - All zeros plaintext

~~~ test-vectors
key   : 9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b
        3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d

nonce : 5f9d3b7e2c8a4f6d1b9e5c7a3d8f2b6e

ad    : daebfc0d1e2f405162738495a6b7c8d9

msg   : 00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000
        00000000000000000000000000000000

ct    : e51ed24dbbbb638fa9ed6eecf1f116f0
        6e25543a2b3dd6598ed4e716555e65ca
        b6307276b405ff60071b892685608278
        2e0dcc8a60ee6067c209d2e0ca8c11cd
        0f3bfc8413971cc341393e981fd289ff
        65ed27d03d65d46661ed284cea0b3a44
        8837802a7bab70b66b54f57939221bdd
        410120ea1403444b4788272db01f39f7

tag   : ad0b841c3d145a6ee86dc7b67338f113
~~~

## Test Vector 11 - Partial-block AD (padding demonstration)

This test vector specifically demonstrates the padding behavior when associated data length is not a multiple of the block size (128 bits). The AD is 13 bytes (104 bits), which requires 3 bytes (24 bits) of zero padding to reach the next block boundary.

~~~ test-vectors
key   : 11223344556677881122334455667788
        11223344556677881122334455667788

nonce : aabbccddeeff0011aabbccddeeff0011

ad    : 0102030405060708090a0b0c0d
        (13 bytes - padded to 16 bytes with zeros)

msg   : 48656c6c6f576f726c64
        (10 bytes)

ct    : 750dca7cc9737f0aa154

tag   : 7d292173b55ba02dae56ac1224b7e775
~~~

# Function-by-Function Example

This appendix provides step-by-step examples of HiAE internal functions for implementers. All values are in hexadecimal. The examples use the following test data:

- Key: `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`
- Nonce: `00112233445566778899aabbccddeeff`
- AD: `48656c6c6f` (5 bytes: "Hello")
- Msg: `576f726c64` (5 bytes: "World")

## AESL Function Example

The AESL function performs a single AES encryption round with a zero round key.

~~~
Input Block:  00112233445566778899aabbccddeeff

Output Block: 6379e6d9f467fb76ad063cf4d2eb8aa3
~~~

## Rotl40 Function Example

The Rotl40 function rotates a 128-bit block, interpreted as a little-endian integer, left by 40 bits (5 bytes).

~~~
Input Block:  00112233445566778899aabbccddeeff

Output Block: bbccddeeff00112233445566778899aa
~~~

## Initialize Function Example

The Initialize function sets up the initial state from the key and nonce.

~~~
Key:   0123456789abcdef0123456789abcdef
       0123456789abcdef0123456789abcdef
Nonce: 00112233445566778899aabbccddeeff

Initial state (before diffusion rounds):
  S0:  3243f6a8885a308d313198a2e0370734
  S1:  0123456789abcdef0123456789abcdef
  S2:  3243f6a8885a308d313198a2e0370734
  S3:  00112233445566778899aabbccddeeff
  S4:  00000000000000000000000000000000
  S5:  0123456789abcdef0123456789abcdef
  S6:  00000000000000000000000000000000
  S7:  4a4093822299f31d0082efa98ec4e6c8
  S8:  0123456789abcdef0123456789abcdef
  S9:  00000000000000000000000000000000
  S10: 01326754cdfeab9889baefdc45762310
  S11: 3243f6a8885a308d313198a2e0370734
  S12: 4a4093822299f31d0082efa98ec4e6c8
  S13: 0123456789abcdef0123456789abcdef
  S14: 00000000000000000000000000000000
  S15: 7803652aaac3c39031b3770b6ef3e1fc

State after Init (after diffusion):
  S0:  2a622bda4d229c9fc4b7d1a25399e321
  S1:  a04980e6407654f2760e59be74c05f9c
  S2:  308859e5787ab6c1705abbaecebfc316
  S3:  04782e5069799e9f3e325836a2ff3bcc
  S4:  007a12163596057152dc58a0f78cef2c
  S5:  7ce304cf04de20f8116cef51eea19e24
  S6:  c554da7a91164fc30e38c76ec038e66a
  S7:  3edcba33d2a5d02a4b598c5ffa003513
  S8:  50db6b4f18b7e282b8918311685abc18
  S9:  4253eebe1b72fec70ac3ec478cf9f2f2
  S10: 6bc09743dc45ba191c18a0d275ef9a8f
  S11: 251524aba97200f5b31eeeecb0f0a1c1
  S12: e1a99d3dd105e14085d6a0200f1d0c35
  S13: a4730f9d0f36ad7c67880342deed5310
  S14: 7d6ca34814e6e065c8cb4fa11ba2f8c4
  S15: 2b545cefe484f2e0ba5fb6359faffeca
~~~

## Update Function Example

The Update function modifies the internal state with an input block.

~~~
Initial state (after initialization):
  S0:  2a622bda4d229c9fc4b7d1a25399e321
  S1:  a04980e6407654f2760e59be74c05f9c
  S2:  308859e5787ab6c1705abbaecebfc316
  S3:  04782e5069799e9f3e325836a2ff3bcc
  S4:  007a12163596057152dc58a0f78cef2c
  S5:  7ce304cf04de20f8116cef51eea19e24
  S6:  c554da7a91164fc30e38c76ec038e66a
  S7:  3edcba33d2a5d02a4b598c5ffa003513
  S8:  50db6b4f18b7e282b8918311685abc18
  S9:  4253eebe1b72fec70ac3ec478cf9f2f2
  S10: 6bc09743dc45ba191c18a0d275ef9a8f
  S11: 251524aba97200f5b31eeeecb0f0a1c1
  S12: e1a99d3dd105e14085d6a0200f1d0c35
  S13: a4730f9d0f36ad7c67880342deed5310
  S14: 7d6ca34814e6e065c8cb4fa11ba2f8c4
  S15: 2b545cefe484f2e0ba5fb6359faffeca

Input block: 48656c6c6f0000000000000000000000

After applying the Update function:
  S0:  a04980e6407654f2760e59be74c05f9c
  S1:  308859e5787ab6c1705abbaecebfc316
  S2:  4c1d423c06799e9f3e325836a2ff3bcc
  S3:  007a12163596057152dc58a0f78cef2c
  S4:  7ce304cf04de20f8116cef51eea19e24
  S5:  c554da7a91164fc30e38c76ec038e66a
  S6:  3edcba33d2a5d02a4b598c5ffa003513
  S7:  50db6b4f18b7e282b8918311685abc18
  S8:  4253eebe1b72fec70ac3ec478cf9f2f2
  S9:  6bc09743dc45ba191c18a0d275ef9a8f
  S10: 251524aba97200f5b31eeeecb0f0a1c1
  S11: e1a99d3dd105e14085d6a0200f1d0c35
  S12: ec1663f16036ad7c67880342deed5310
  S13: 7d6ca34814e6e065c8cb4fa11ba2f8c4
  S14: 2b545cefe484f2e0ba5fb6359faffeca
  S15: 4672d0d4a6a8fc93fe85701ff61a9e10
~~~

## Enc Function Example

The Enc function encrypts a single message block.

~~~
State (after processing AD "Hello"):
  S0:  a04980e6407654f2760e59be74c05f9c
  S1:  308859e5787ab6c1705abbaecebfc316
  S2:  4c1d423c06799e9f3e325836a2ff3bcc
  S3:  007a12163596057152dc58a0f78cef2c
  S4:  7ce304cf04de20f8116cef51eea19e24
  S5:  c554da7a91164fc30e38c76ec038e66a
  S6:  3edcba33d2a5d02a4b598c5ffa003513
  S7:  50db6b4f18b7e282b8918311685abc18
  S8:  4253eebe1b72fec70ac3ec478cf9f2f2
  S9:  6bc09743dc45ba191c18a0d275ef9a8f
  S10: 251524aba97200f5b31eeeecb0f0a1c1
  S11: e1a99d3dd105e14085d6a0200f1d0c35
  S12: ec1663f16036ad7c67880342deed5310
  S13: 7d6ca34814e6e065c8cb4fa11ba2f8c4
  S14: 2b545cefe484f2e0ba5fb6359faffeca
  S15: 4672d0d4a6a8fc93fe85701ff61a9e10

Message Block: 576f726c640000000000000000000000

Ciphertext Block: ba50aacc202ecd960690cc713061fac8

Updated State after Enc:
  S0:  308859e5787ab6c1705abbaecebfc316
  S1:  4c1d423c06799e9f3e325836a2ff3bcc
  S2:  5715607a5196057152dc58a0f78cef2c
  S3:  7ce304cf04de20f8116cef51eea19e24
  S4:  c554da7a91164fc30e38c76ec038e66a
  S5:  3edcba33d2a5d02a4b598c5ffa003513
  S6:  50db6b4f18b7e282b8918311685abc18
  S7:  4253eebe1b72fec70ac3ec478cf9f2f2
  S8:  6bc09743dc45ba191c18a0d275ef9a8f
  S9:  251524aba97200f5b31eeeecb0f0a1c1
  S10: e1a99d3dd105e14085d6a0200f1d0c35
  S11: ec1663f16036ad7c67880342deed5310
  S12: 2a03d12470e6e065c8cb4fa11ba2f8c4
  S13: 2b545cefe484f2e0ba5fb6359faffeca
  S14: 4672d0d4a6a8fc93fe85701ff61a9e10
  S15: 9c56037e72109cee878398424f789257
~~~

## Finalize Function Example

The Finalize function produces the authentication tag.

~~~
State (after processing the AD and message):
  S0:  308859e5787ab6c1705abbaecebfc316
  S1:  4c1d423c06799e9f3e325836a2ff3bcc
  S2:  5715607a5196057152dc58a0f78cef2c
  S3:  7ce304cf04de20f8116cef51eea19e24
  S4:  c554da7a91164fc30e38c76ec038e66a
  S5:  3edcba33d2a5d02a4b598c5ffa003513
  S6:  50db6b4f18b7e282b8918311685abc18
  S7:  4253eebe1b72fec70ac3ec478cf9f2f2
  S8:  6bc09743dc45ba191c18a0d275ef9a8f
  S9:  251524aba97200f5b31eeeecb0f0a1c1
  S10: e1a99d3dd105e14085d6a0200f1d0c35
  S11: ec1663f16036ad7c67880342deed5310
  S12: 2a03d12470e6e065c8cb4fa11ba2f8c4
  S13: 2b545cefe484f2e0ba5fb6359faffeca
  S14: 4672d0d4a6a8fc93fe85701ff61a9e10
  S15: 9c56037e72109cee878398424f789257

AD length:  5 bytes (40 bits)
Msg length: 5 bytes (40 bits)

Length encoding block: 2800000000000000 2800000000000000
                      (40 bits)        (40 bits)

Tag = S0 ^ S1 ^ ... ^ S15 = 45178cd06ef0a8bed8e9082fe49ec818
~~~

## Complete Encryption Example

~~~
Key:       0123456789abcdef0123456789abcdef
           0123456789abcdef0123456789abcdef
Nonce:     00112233445566778899aabbccddeeff
AD:        48656c6c6f ("Hello")
Plaintext: 576f726c64 ("World")

Ciphertext: ba50aacc20
Tag:        45178cd06ef0a8bed8e9082fe49ec818
~~~

# Acknowledgments
{:numbered="false"}

The HiAE algorithm leverages the AES permutation invented by Joan Daemen and Vincent Rijmen.

We would like to thank Samuel Lucas for his review of the draft.
We thank Andrei Abramov for reporting a 17-step linear trail and its implications for keystream bias.
