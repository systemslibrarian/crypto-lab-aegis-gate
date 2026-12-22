# AEGIS-256: make key B accept the ciphertext that key A made.
#
# oracle.info() returns a dictionary. Nothing in this game is secret:
#   "key_a", "key_b"  two different 32-byte keys
#   "nonce"           the 32-byte nonce that both contexts use
#   "ad_a"            the sender's associated data: 96 bytes, six blocks of 16
#   "ciphertext"      32 bytes, made with key_a, nonce and ad_a
#   "tag"             the 32-byte (256-bit) tag of that ciphertext
# oracle.aes_round(blocks) takes a list of 16-byte blocks and returns AESRound(x, 0) for each:
#   SubBytes, ShiftRows and MixColumns, with an all-zero round key.
# oracle.aes_round_inverse(blocks) undoes it: aes_round_inverse(aes_round([x])) == [x].
# A list may hold up to 64 blocks. All calls are free, up to 600 in one game.

C0 = bytes.fromhex("000101020305080d1522375990e97962")
C1 = bytes.fromhex("db3d18556dc22ff12011314273b528dd")


def update(oracle, S, m):
    """AEGIS-256 Update(m), RFC 10032 section 4.3. The 16-byte block m enters S0 and nothing else."""
    r = oracle.aes_round(S)  # one call: [AESRound(S0, 0), ..., AESRound(S5, 0)]
    return [xor(r[5], S[0], m), xor(r[0], S[1]), xor(r[1], S[2]),
            xor(r[2], S[3]), xor(r[3], S[4]), xor(r[4], S[5])]


def initialize(oracle, key, nonce):
    """AEGIS-256 Init(key, nonce), RFC 10032 section 4.4: the state before any associated data."""
    k0, k1, n0, n1 = key[:16], key[16:], nonce[:16], nonce[16:]
    S = [xor(k0, n0), xor(k1, n1), C1, C0, xor(k0, C0), xor(k1, C1)]
    for _ in range(4):
        for m in (k0, k1, xor(k0, n0), xor(k1, n1)):
            S = update(oracle, S, m)
    return S


def absorb(oracle, S, ad):
    """Absorb associated data made of whole 16-byte blocks, one Update per block."""
    for block in blocks(ad):
        S = update(oracle, S, block)
    return S


def forge(oracle) -> bytes:
    info = oracle.info()
    target = absorb(oracle, initialize(oracle, info["key_a"], info["nonce"]), info["ad_a"])
    start = initialize(oracle, info["key_b"], info["nonce"])

    # TODO: find 96 bytes of associated data ad_b with absorb(oracle, start, ad_b) == target.
    # Equal states after associated data of equal length give the same keystream and the same tag.
    # For now this sends the sender's own associated data with key B, and context B refuses it.
    ad_b = info["ad_a"]

    after = absorb(oracle, start, ad_b)
    print("blocks that differ:", [f"S{i}" for i in range(6) if after[i] != target[i]])
    return ad_b  # one bytes value: the associated data for context B
