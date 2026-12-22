# AEGIS-256: make key B accept the ciphertext that key A made.
# Worked answer: steer key B's state onto key A's state with six blocks of associated data.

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


def steer(oracle, S, firsts):
    """Absorb one block for each entry of firsts, chosen so that S0 becomes that entry.
    Return all seven states (before, and after each block) and the associated data."""
    states, ad = [S], b""
    for first in firsts:
        r = oracle.aes_round(S)
        ad += xor(first, r[5], S[0])  # the new S0 is AESRound(S5, 0) ^ S0 ^ m, so this m makes it `first`
        S = [first, xor(r[0], S[1]), xor(r[1], S[2]), xor(r[2], S[3]), xor(r[3], S[4]), xor(r[4], S[5])]
        states.append(S)
    return states, ad


def forge(oracle) -> bytes:
    info = oracle.info()
    target = absorb(oracle, initialize(oracle, info["key_a"], info["nonce"]), info["ad_a"])
    start = initialize(oracle, info["key_b"], info["nonce"])

    # Each block of associated data only sets S0, but the other blocks inherit it, one step at a
    # time: block j after step i is AESRound(block j-1 after step i-1, 0) ^ (block j after step i-1).
    # So after six steps, S5 depends only on the first choice, S4 only on the first two, and so on.
    firsts = [bytes(16)] * 6  # S0 after each step; the ones not chosen yet stay zero
    for k in range(5):
        states, _ = steer(oracle, start, firsts)
        j = 5 - k                      # choice k decides block S(5-k) at the end
        need = target[j]
        for i in range(6, k + 1, -1):  # walk back: Sj after step 6, S(j-1) after step 5, ...
            l = j - (6 - i)
            # Undo one step of the chain. The block we xor here does not depend on the choices still open.
            need = oracle.aes_round_inverse([xor(need, states[i - 1][l])])[0]
        firsts[k] = need               # this is S0 after step k + 1
    firsts[5] = target[0]              # the last block sets S0 directly
    states, ad_b = steer(oracle, start, firsts)
    return ad_b
