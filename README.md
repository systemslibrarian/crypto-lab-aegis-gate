# crypto-lab-aegis-gate

## What It Is
Browser-based AEGIS-256 authenticated encryption demo implementing
[RFC 10032](https://www.rfc-editor.org/rfc/rfc10032) (CFRG, September 2026),
an IRTF Informational RFC rather than an Internet Standard. AEGIS-256 is an
AES-based AEAD designed for high-performance applications, using the AES
round function directly to build a sponge-like construction with 768-bit
state and 256-bit nonces. All 6-state updates, AES round function, and
the authentication tag derivation are implemented from the RFC
and verified against its Appendix A.3 test vectors. Both the 128-bit and
256-bit tag variants are supported. No external crypto libraries are used;
the AES S-box, ShiftRows, MixColumns, and GF(2^8) multiplication are
implemented from FIPS 197.

The page opens by replaying all nine encryption and rejection vectors in RFC 10032 Appendix A.3 through this
implementation's own encrypt path, in your browser, and showing the result
byte-for-byte — both the five encryption vectors (ciphertext, 128-bit tag,
256-bit tag, and a decrypt round-trip) and the four must-reject forgery
vectors, so "verified against the official vectors" is something you watch
happen rather than take on trust. The same vectors are exercised in the test
suite (`npm test`), and a guard test keeps the in-browser copy byte-identical
to the authoritative fixture so the two cannot drift.

A Python **Challenge** after the exhibits lets you build Exhibit 7's result
yourself with fresh random keys: you steer a second key's state onto the
sender's state with six blocks of associated data, and the page measures how
often the lab's real decryption accepts one ciphertext under both keys.

A collapsible **"New to AEAD?" primer** sits above Exhibit 1, defining
plaintext, ciphertext, tag, nonce, and associated data in plain language —
before any hex appears — so a newcomer has an on-ramp and a cryptographer can
skip it.

Seven interactive exhibits go beyond a byte dump:

- **Encrypt / tamper (Exhibit 1)** — encrypt your own input with either tag
  length, flip a single bit of ciphertext or tag and see exactly where it
  landed, and watch the recomputed tag diverge in nearly every byte. A failed
  tamper links straight to the avalanche in Exhibit 2 that explains why one bit
  changes the whole tag. The recomputed-tag display is explicitly teaching-only:
  [RFC 10032 §9.2](https://www.rfc-editor.org/rfc/rfc10032.html#section-9.2)
  requires production implementations to release neither unverified plaintext
  nor the computed tag after verification fails, and the repository's ordinary
  high-level decrypt wrapper returns only `null`. Any scenario is shareable as a
  URL, so a class can open one link in a known state.
- **The state machine, live (Exhibit 2)** — step Init / Absorb / Enc / Finalize
  on the real implementation, with an animated dataflow diagram, byte-level
  diff highlighting between steps, the extracted keystream `Z`, and the
  compacted RFC 10032 pseudocode alongside, highlighting whichever function ran.
  A collapsible **"open the black box"** sub-panel runs one real AES round on the
  live S0 block stage by stage — SubBytes (S-box), ShiftRows, MixColumns, and the
  round-key XOR — so "AES-based" becomes a mechanism you watch, not an assertion.
  An avalanche heatmap shows one flipped nonce bit diffusing to ~50% of the
  768-bit state across the 16 setup updates.
- **The nonce-reuse catastrophe (Exhibit 3)** — the known-message comparison
  highlights the plaintext recovered in the exercise. The remaining bytes are
  unrecovered in this exercise. The observed boundary gives no confidentiality
  assurance under nonce reuse. Use a unique nonce for each encryption under the
  same key ([RFC 10032 §9.1.1](https://www.rfc-editor.org/rfc/rfc10032.html#section-9.1.1)).
- **Birthday-bound explorer (Exhibit 4)** — a slider comparing random-nonce
  collision probability for 96-bit vs 256-bit nonces, one reason to choose AEGIS-256.
- **Live throughput benchmark (Exhibit 5)** and the **AEGIS family table
  (Exhibit 6)** covering AEGIS-128L, 256, and the 128X/256X parallel variants. The benchmark compares two implementations on the current device. The teaching AES round uses a state byte to index its substitution table. Its memory accesses depend on that state, and a throughput measurement cannot establish constant-time execution. The AES-GCM row calls Web Crypto, which may use hardware instructions. [Teaching AES round](src/aes.ts) and [benchmark](src/benchmark.ts).
  [Bitslicing the AEGIS](https://eprint.iacr.org/2026/1338) describes a
  constant-time alternative, but its pure-JavaScript comparison is for
  AEGIS-128L and its measurements are platform-, representation-, and
  message-size-specific, not results for this AEGIS-256 implementation or
  browser-native Web Crypto. The security note separately scopes the 2019
  linear-bias result: its best AEGIS-256 single characteristic has squared
  correlation contribution about 2^-162, implying roughly 2^162 known- or
  constant-plaintext blocks before combination gains, possibly aggregated
  across keys. It is a theoretical distinguisher, not practical key recovery;
  the paper cautions about linear hulls and nonlinear-input dependencies.
- **One ciphertext, two keys (Exhibit 7)** — replay the AEGIS-256 vector from
  Derbez et al., [Key Committing Attacks against AES-based AEAD Schemes](https://doi.org/10.46586/tosc.v2024.i1.135-157),
  Appendix A.2 (journal p.156 / PDF p.22). Two known keys with constructed,
  different associated data accept the same ciphertext/tag and plaintext. The
  real six-block state trace shows convergence after AD; using identical AD or
  flipping a bit of the constructed AD rejects the second context. The 128-bit
  tag uses the published bytes; the 256-bit tag is recomputed by the real
  encryptor. This is a full-robustness counterexample, not unknown-key recovery
  or a forgery against a fixed unknown key. Longer tags do not repair this
  constructed state collision. Changing a control retires the previous result.
- **Challenge: one ciphertext, two keys** — after Exhibit 7, you write the
  attack yourself in Python, in the page. Every game draws two new keys, and
  your program writes the associated data that makes the second key accept the
  first key's ciphertext and 256-bit tag. See [Challenge](#challenge-one-ciphertext-two-keys).

## Challenge: one ciphertext, two keys

The Challenge panel (Forge, Advanced) runs your Python in the page, in a separate worker. The
same game is in the take-home kit: download `aegis-gate-python-kit.zip` from the panel, or use
the `python/` folder of this repository (`python3 run_game.py starters/second_context.py`).

- **What your program receives.** `def forge(oracle) -> bytes:`. Every game draws two new
  different 32-byte keys, a 32-byte nonce, 96 bytes of associated data for the sender and a
  32-byte message. The sender (context A) seals the message with key A and a 256-bit tag.
  `oracle.info()` returns `key_a`, `key_b`, `nonce`, `ad_a`, `ciphertext` and `tag`. Both keys
  are public: this is the known-key setting of key commitment. `oracle.aes_round(blocks)` returns
  AESRound(x, 0) for each 16-byte block in a list, and `oracle.aes_round_inverse(blocks)` undoes
  it. All three are free, up to 600 calls in one game, with at most 64 blocks per list.
- **What it must return.** One bytes value of at most 1024 bytes: the associated data for
  context B (key B, the same nonce).
- **How a game is won.** The lab's own `aegis256Decrypt` accepts the same ciphertext and tag
  under key A with the sender's associated data, and under key B with yours, and the two keys
  differ. When B refuses, the result names the state blocks that still differ. An exception, a
  wrong return type, a broken limit or a timeout is an error, never a win.
- **Predicted results.** An associated-data block enters through S0 only, but after six blocks
  S5 depends only on the first block, S4 on the first two, and so on, so six blocks (96 bytes)
  can steer key B's state to any state, using 15 inverse rounds. The worked solution wins every
  game (90 free calls). The starter, which sends the sender's own associated data, and the
  control, which fixes only S0, win no game: a wrong state matches the 256-bit tag with
  probability about 2^-256.
- **The fix.** [RFC 10032 §9.1.2](https://www.rfc-editor.org/rfc/rfc10032.html#section-9.1.2)
  says AEGIS is fully committing only when an attacker cannot control the associated data. For
  protocols that need commitment it describes two fixes: hash the associated data and pass the
  hash as the associated data, or feed the associated data into a collision-resistant key
  derivation function that makes the key, and leave the associated data empty.
- **The kit.** `starters/` and `solutions/` (`second_context.py`), `oracle.py` (the same rules,
  limits and messages as the page), `run_game.py`, `labkit/aegis.py` (a small AEGIS-256 and AES
  round for this game only, checked against RFC 10032 Appendix A), and `tests/` with
  `fixtures/key-commitment.json`. The fixture's game was sealed and judged by libsodium's
  AEGIS-256; both the page's unit tests and the kit's tests reproduce it.

## When to Use It
- Understanding AES-based AEADs beyond AES-GCM and how nonce size changes deployment risk
- Teaching sponge-like AEAD construction with a 6-block update function
- Comparing nonce handling: 96-bit (AES-GCM) vs 256-bit (AEGIS-256)
- Evaluating AEGIS-256 ideas for high-throughput protocols and systems
- Not for interoperability-critical TLS production paths today: the AEGIS cipher suites in the [IANA TLS Cipher Suites registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4) — TLS_AEGIS_256_SHA512 (0x13,0x06) and TLS_AEGIS_128L_SHA256 (0x13,0x07) — are marked Recommended: N and cite an individual draft, so peer support cannot be assumed
- Do NOT rely on this pure-TypeScript build as production crypto — it is a teaching demo, not native-speed hardened code

## Live Demo

**[systemslibrarian.github.io/crypto-lab-aegis-gate](https://systemslibrarian.github.io/crypto-lab-aegis-gate/)**

The page replays the nine RFC 10032 Appendix A.3 encryption and rejection vectors in your browser, showing each result byte-for-byte, lets you encrypt and authenticate your own inputs with both the 128-bit and 256-bit tag variants, steps the AEGIS state machine beside the RFC pseudocode, and demonstrates the nonce-reuse catastrophe as a live known-plaintext recovery. The separate Update test vector is checked in the unit suite.

## What Can Go Wrong
- RFC 10032 is a finalized IRTF Informational RFC, not an Internet Standard; the two AEGIS TLS cipher-suite code points IANA has registered are Recommended: N (not evaluated by the IETF) and reference an individual draft, not an RFC
- Nonce reuse is catastrophic: same key+nonce across messages leaks plaintext relationships and breaks security
- This implementation is pure TypeScript for education, not native-speed production crypto
- A successful tag check need not identify a unique key: Exhibit 7 executes a
  known-key/variable-AD counterexample for AEGIS-256. This does not contradict
  fixed-key AEAD authenticity; attacker control and the security notion matter.

## Real-World Usage
- Designed by Hongjun Wu and Bart Preneel as a CAESAR competition finalist and described in RFC 10032 (September 2026)
- Implemented across the ecosystem, including libsodium and the Zig standard library
- Of active interest for high-throughput protocols and networking environments where AES hardware acceleration is available
- RFC publication records CFRG consensus but is not an IETF standards-track approval or regulatory certification; verify such claims independently

**Standards reviewed 15 November 2026:** the [IANA TLS Cipher Suites registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4) (last updated 5 November 2026) lists TLS_AEGIS_256_SHA512 (0x13,0x06) and TLS_AEGIS_128L_SHA256 (0x13,0x07), DTLS-OK, Recommended: N, reference draft-denis-tls-aegis-07 — an individual submission dated 18 September 2026 with no formal standing in the IETF standards process. Per [RFC 9847 §3](https://www.rfc-editor.org/rfc/rfc9847.html#section-3), "N" means the item has not been evaluated by the IETF; it "does not necessarily mean that the mechanism is flawed, only that no consensus exists."

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-aegis-gate
cd crypto-lab-aegis-gate
npm install
npm run dev
```

## Build and Verify

```bash
npm ci
npm test                          # Python kit tests, then the unit tests
npx playwright install chromium
npm run build
npm run test:a11y                 # every browser spec, including e2e/challenge.spec.ts
node tools/check-commitment-mutations.mjs
npm run test:challenge-mutations  # deliberate mistakes in the Challenge game
```

`npm test` runs 19 Python kit tests and 104 unit tests in 13 files, among them 8 for the
Challenge game (`test/key-commitment-challenge.test.ts`). The browser suite has 40 tests,
12 of them in `e2e/challenge.spec.ts`; the accessibility gate also scans a finished and a
stopped Challenge. `npm run test:challenge-mutations` makes 47 deliberate mistakes in
`src/challenge/key-commitment.ts`, one at a time, and requires the named unit test to fail for
each.

The unit suite includes the published commitment vector, both tag lengths,
and identical-AD / tampered-AD rejection controls. Browser checks exercise the
displayed authentication results, state convergence, and result retirement;
the accessibility sweep includes all six commitment scenarios. The mutation
runner independently breaks authentication, state differences, and the negative
claim, requiring each owning browser assertion to fail after a successful build,
then restores the original source and verifies the bundle hash.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **AEGIS specification.** F. Denis, S. Lucas. The AEGIS Authenticated Encryption Algorithms. RFC 10032, 2026. [doi:10.17487/RFC10032](https://doi.org/10.17487/RFC10032). The defining algorithm reference, published as an IRTF Informational RFC.
- **Original AEGIS paper.** Hongjun Wu, Bart Preneel. AEGIS: A Fast Authenticated Encryption Algorithm. Selected Areas in Cryptography – SAC 2013, Springer, 2014, pp. 185-201. [doi:10.1007/978-3-662-43414-7_10](https://doi.org/10.1007/978-3-662-43414-7_10). The designers' paper that introduced AEGIS, including AEGIS-256 with its six-block state updated by AES rounds, the state that Exhibit 2 steps through; use RFC 10032 for current parameters such as the 256-bit tag.
- **AES round component.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). The AES standard for the round function used inside AEGIS, a separate construction.
- **Nonce reuse in CAESAR candidates.** Serge Vaudenay, Damian Vizár. Can Caesar Beat Galois? Robustness of CAESAR Candidates Against Nonce Reusing and High Data Complexity Attacks. Applied Cryptography and Network Security – ACNS 2018, Springer, 2018, pp. 476-494. [doi:10.1007/978-3-319-93387-0_25](https://doi.org/10.1007/978-3-319-93387-0_25). Asks whether the candidates of CAESAR, the competition whose final portfolio includes AEGIS, are more robust than GCM when nonces are reused or the attacker has very large amounts of data; Exhibit 3 shows the keystream leak when AEGIS-256 reuses a key and nonce.
- **Cache-timing attacks on AES.** Dag Arne Osvik, Adi Shamir, Eran Tromer. Cache Attacks and Countermeasures: The Case of AES. Topics in Cryptology – CT-RSA 2006, Springer, 2005, pp. 1-20. [doi:10.1007/11605805_1](https://doi.org/10.1007/11605805_1). Attacks on AES software through the state of the CPU cache, with countermeasures; background to Exhibit 5's warning that the teaching AES round indexes its substitution table with a state byte and so cannot claim constant-time execution.
- **Linear keystream biases in AEGIS.** Maria Eichlseder, Marcel Nageler, Robert Primas. Analyzing the Linear Keystream Biases in AEGIS. IACR Transactions on Symmetric Cryptology 2019(4), 2020, pp. 348-368. [doi:10.46586/tosc.v2019.i4.348-368](https://doi.org/10.46586/tosc.v2019.i4.348-368). Improves the linear keystream approximations that Minaud found in 2014, which for AEGIS-256 still need very large amounts of data, and proves bounds for single linear characteristics; Exhibit 6's linear-bias note is drawn from this paper.
- **Key robustness for authenticated encryption.** Pooya Farshim, Claudio Orlandi, Răzvan Roşie. Security of Symmetric Primitives under Incorrect Usage of Keys. IACR Transactions on Symmetric Cryptology 2017(1), 2017, pp. 449-473. [doi:10.46586/tosc.v2017.i1.449-473](https://doi.org/10.46586/tosc.v2017.i1.449-473). Defines key robustness, under which no ciphertext is valid under two different keys, and shows that ordinary AE security does not imply it when keys are known or chosen by the adversary: the reason Exhibit 7 does not contradict AEGIS's fixed-key authenticity.
- **Key-committing attack on AEGIS.** Patrick Derbez, Pierre-Alain Fouque, Takanori Isobe, Mostafizar Rahman, André Schrottenloher. Key Committing Attacks against AES-based AEAD Schemes. IACR Transactions on Symmetric Cryptology 2024(1), 2024, pp. 135-157. [doi:10.46586/tosc.v2024.i1.135-157](https://doi.org/10.46586/tosc.v2024.i1.135-157). Shows that AEGIS is not fully committing, with an attack on all its variants in the FROB game, verified experimentally: one ciphertext decrypts under two different sets of key and associated data. Exhibit 7 replays the paper's AEGIS-256 vector, and the Challenge asks you to rebuild the attack.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Ascon](https://systemslibrarian.github.io/crypto-lab-ascon/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
