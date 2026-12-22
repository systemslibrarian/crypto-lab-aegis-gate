"""AEGIS-256 (RFC 10032, section 4) and one AES round, for this classroom game only.

This is a small, slow teaching copy written for the take-home kit. It is checked against the
published values of RFC 10032 Appendix A in tests/test_kit.py. Do not use it to protect data:
it is not constant-time, and it has had no review.

A state is a list of six 16-byte blocks, S0 to S5.
"""

C0 = bytes.fromhex("000101020305080d1522375990e97962")
C1 = bytes.fromhex("db3d18556dc22ff12011314273b528dd")


def _times(a, b):
    """a times b in the AES field GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = (a << 1) ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return product


def _sbox():
    """The AES S-box from its definition: the field inverse, then the affine map."""
    inverse = [0] * 256
    for x in range(1, 256):
        inverse[x] = next(y for y in range(1, 256) if _times(x, y) == 1)
    box = []
    for x in range(256):
        b = inverse[x]
        rotated = b
        for shift in (1, 2, 3, 4):
            rotated ^= ((b << shift) | (b >> (8 - shift))) & 0xFF
        box.append(rotated ^ 0x63)
    return box


SBOX = _sbox()
INVERSE_SBOX = [0] * 256
for _x, _y in enumerate(SBOX):
    INVERSE_SBOX[_y] = _x


def xor(*parts):
    out = bytearray(len(parts[0]))
    for part in parts:
        for i, byte in enumerate(part):
            out[i] ^= byte
    return bytes(out)


def aes_round(block):
    """AESRound(block, 0): SubBytes, ShiftRows and MixColumns, with no round key."""
    s = [SBOX[b] for b in block]
    # The 16 bytes are a 4 x 4 grid stored column by column; row r moves r places to the left.
    s = [s[4 * ((i // 4 + i % 4) % 4) + i % 4] for i in range(16)]
    out = bytearray(16)
    for c in range(0, 16, 4):
        a0, a1, a2, a3 = s[c:c + 4]
        out[c] = _times(a0, 2) ^ _times(a1, 3) ^ a2 ^ a3
        out[c + 1] = a0 ^ _times(a1, 2) ^ _times(a2, 3) ^ a3
        out[c + 2] = a0 ^ a1 ^ _times(a2, 2) ^ _times(a3, 3)
        out[c + 3] = _times(a0, 3) ^ a1 ^ a2 ^ _times(a3, 2)
    return bytes(out)


def aes_round_inverse(block):
    """The block x with aes_round(x) == block: InvMixColumns, InvShiftRows, InvSubBytes."""
    s = [0] * 16
    for c in range(0, 16, 4):
        a0, a1, a2, a3 = block[c:c + 4]
        s[c] = _times(a0, 14) ^ _times(a1, 11) ^ _times(a2, 13) ^ _times(a3, 9)
        s[c + 1] = _times(a0, 9) ^ _times(a1, 14) ^ _times(a2, 11) ^ _times(a3, 13)
        s[c + 2] = _times(a0, 13) ^ _times(a1, 9) ^ _times(a2, 14) ^ _times(a3, 11)
        s[c + 3] = _times(a0, 11) ^ _times(a1, 13) ^ _times(a2, 9) ^ _times(a3, 14)
    out = [0] * 16
    for i in range(16):
        out[4 * ((i // 4 + i % 4) % 4) + i % 4] = INVERSE_SBOX[s[i]]
    return bytes(out)


def update(state, m):
    """Update(m), RFC 10032 section 4.3."""
    s0, s1, s2, s3, s4, s5 = state
    return [xor(aes_round(s5), s0, m), xor(aes_round(s0), s1), xor(aes_round(s1), s2),
            xor(aes_round(s2), s3), xor(aes_round(s3), s4), xor(aes_round(s4), s5)]


def initialize(key, nonce):
    """Init(key, nonce), RFC 10032 section 4.4."""
    k0, k1, n0, n1 = key[:16], key[16:], nonce[:16], nonce[16:]
    state = [xor(k0, n0), xor(k1, n1), C1, C0, xor(k0, C0), xor(k1, C1)]
    for _ in range(4):
        for m in (k0, k1, xor(k0, n0), xor(k1, n1)):
            state = update(state, m)
    return state


def _pad(data):
    return data + bytes(-len(data) % 16)


def absorb_all(state, ad):
    """Absorb every block of the associated data; the last one is filled with zero bytes."""
    for start in range(0, len(ad), 16):
        state = update(state, _pad(ad[start:start + 16]))
    return state


def _keystream(state):
    return xor(state[1], state[4], state[5], bytes(a & b for a, b in zip(state[2], state[3])))


def _finalize(state, ad_length, message_length):
    t = xor(state[3], (8 * ad_length).to_bytes(8, "little") + (8 * message_length).to_bytes(8, "little"))
    for _ in range(7):
        state = update(state, t)
    return xor(state[0], state[1], state[2]) + xor(state[3], state[4], state[5])


def encrypt(key, nonce, ad, message):
    """Return (ciphertext, 256-bit tag)."""
    state = absorb_all(initialize(key, nonce), ad)
    ciphertext = b""
    for start in range(0, len(message), 16):
        piece = message[start:start + 16]
        ciphertext += xor(_pad(piece), _keystream(state))[:len(piece)]
        state = update(state, _pad(piece))
    return ciphertext, _finalize(state, len(ad), len(message))


def decrypt(key, nonce, ad, ciphertext, tag):
    """Return the message, or None when the 256-bit tag does not match."""
    state = absorb_all(initialize(key, nonce), ad)
    message = b""
    for start in range(0, len(ciphertext), 16):
        piece = ciphertext[start:start + 16]
        plain = xor(_pad(piece), _keystream(state))[:len(piece)]
        message += plain
        state = update(state, _pad(plain))
    expected = _finalize(state, len(ad), len(ciphertext))
    difference = len(expected) ^ len(tag)
    for a, b in zip(expected, tag):
        difference |= a ^ b
    return message if difference == 0 else None
