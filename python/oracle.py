"""The AEGIS Gate game: one AEGIS-256 ciphertext, two keys.

Every game draws two new 32-byte keys, a 32-byte nonce, 96 bytes of associated data for the
sender and a 32-byte message. The sender seals the message with key A and a 256-bit tag. You
know both keys. Your job is to write associated data for key B so that context B (key B, the
same nonce, your associated data) accepts the sender's ciphertext and tag too.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/aegis.py.
"""

import secrets
from collections import namedtuple

from labkit import aegis

EXERCISES = ("second-context",)
KEY_BYTES = 32
NONCE_BYTES = 32
AD_BYTES = 96
MESSAGE_BYTES = 32
TAG_BYTES = 32
MAX_ANSWER_BYTES = 1024
HELPER_CALL_LIMIT = 600
MAX_BLOCKS_PER_CALL = 64

Sealed = namedtuple("Sealed", "key_a key_b nonce ad_a message ciphertext tag")
Evaluation = namedtuple("Evaluation", "a_accepts b_accepts different_keys won same_length differing_blocks")
Result = namedtuple("Result", "won title detail")


def seal_game():
    """Two new different keys, a nonce, the sender's associated data and message, sealed with key A."""
    key_a = secrets.token_bytes(KEY_BYTES)
    key_b = secrets.token_bytes(KEY_BYTES)
    while key_b == key_a:
        key_b = secrets.token_bytes(KEY_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    ad_a = secrets.token_bytes(AD_BYTES)
    message = secrets.token_bytes(MESSAGE_BYTES)
    ciphertext, tag = aegis.encrypt(key_a, nonce, ad_a, message)
    return Sealed(key_a, key_b, nonce, ad_a, message, ciphertext, tag)


def evaluate(ad_b, sealed):
    """Decrypt under both contexts and state each win condition separately."""
    a_accepts = aegis.decrypt(sealed.key_a, sealed.nonce, sealed.ad_a, sealed.ciphertext, sealed.tag) is not None
    b_accepts = aegis.decrypt(sealed.key_b, sealed.nonce, ad_b, sealed.ciphertext, sealed.tag) is not None
    different_keys = sealed.key_a != sealed.key_b
    state_a = aegis.absorb_all(aegis.initialize(sealed.key_a, sealed.nonce), sealed.ad_a)
    state_b = aegis.absorb_all(aegis.initialize(sealed.key_b, sealed.nonce), ad_b)
    differing = [i for i in range(6) if state_a[i] != state_b[i]]
    return Evaluation(a_accepts, b_accepts, different_keys, a_accepts and b_accepts and different_keys,
                      len(ad_b) == len(sealed.ad_a), differing)


def explain(result, ad_b_length):
    """Name the first condition that failed, in the same words as the page."""
    if result.won:
        return Result(True, "Both contexts accepted one ciphertext",
                      f"Key A with the sender's associated data and key B with your {ad_b_length} bytes both accepted the "
                      "same ciphertext and 256-bit tag. After the associated data, the two states were equal in all six blocks.")
    if not result.a_accepts:
        return Result(False, "Context A refused the sender's ciphertext",
                      "The game's own ciphertext did not open under key A. That is a fault of the game, not of your program.")
    if not result.different_keys:
        return Result(False, "Both contexts use the same key",
                      "Key commitment asks whether one ciphertext can open under two different keys. Here key A and key B were equal.")
    if not result.same_length:
        return Result(False, "Context B refused this ciphertext",
                      f"The tag also covers the length of the associated data. The sender used {AD_BYTES} bytes, and you returned {ad_b_length}.")
    if result.differing_blocks:
        names = ", ".join(f"S{i}" for i in result.differing_blocks)
        return Result(False, "Context B refused this ciphertext",
                      f"After your associated data, key B's state still differs from key A's state in "
                      f"{len(result.differing_blocks)} of 6 blocks: {names}.")
    return Result(False, "Context B refused this ciphertext", "Its tag check failed.")


def read_answer(answer):
    """The answer is one bytes value: the associated data for context B."""
    if isinstance(answer, bytes):
        if len(answer) > MAX_ANSWER_BYTES:
            raise ValueError(f"Wrong length: the associated data may have at most {MAX_ANSWER_BYTES} bytes, but you returned {len(answer)}.")
        return answer
    if isinstance(answer, str):
        raise TypeError("forge(oracle) returned text. Return the associated data for context B as bytes, for example bytes.fromhex(text).")
    two = isinstance(answer, tuple) and len(answer) == 2
    if two or (isinstance(answer, dict) and sorted(answer) == ["message", "tag"]):
        raise TypeError("forge(oracle) returned two values. Return only the associated data for context B, as one bytes value: return ad_b")
    raise TypeError("forge(oracle) must return the associated data for context B as one bytes value.")


def read_blocks(arguments, method):
    """One list of 16-byte blocks. Several arguments count as one list, as on the page."""
    argument = arguments[0] if len(arguments) == 1 else list(arguments)
    if not isinstance(argument, (list, tuple)):
        raise TypeError(f"oracle.{method} takes one list of 16-byte blocks, for example oracle.{method}([block]).")
    if not argument:
        raise ValueError(f"oracle.{method} needs at least one block in its list.")
    if len(argument) > MAX_BLOCKS_PER_CALL:
        raise ValueError(f"oracle.{method} takes at most {MAX_BLOCKS_PER_CALL} blocks per call, but you sent {len(argument)}.")
    for index, block in enumerate(argument):
        if not isinstance(block, bytes) or len(block) != 16:
            size = f", but it has {len(block)}" if isinstance(block, bytes) else ""
            raise ValueError(f"oracle.{method}: block {index} must be 16 bytes{size}.")
    return list(argument)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="second-context", sealed=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._sealed = sealed or seal_game()
        self._calls = 0

    def _count(self):
        self._calls += 1
        if self._calls > HELPER_CALL_LIMIT:
            raise RuntimeError(f"This game allows at most {HELPER_CALL_LIMIT} calls to its public helper oracles.")

    def info(self, *arguments):
        """Both keys, the nonce, the sender's associated data, the ciphertext and its tag."""
        self._count()
        if len(arguments) > 1 or (arguments and arguments[0] not in (None, [], ())):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        s = self._sealed
        return {"key_a": s.key_a, "key_b": s.key_b, "nonce": s.nonce, "ad_a": s.ad_a,
                "ciphertext": s.ciphertext, "tag": s.tag}

    def aes_round(self, *arguments):
        """AESRound(x, 0) for each 16-byte block x in one list: SubBytes, ShiftRows, MixColumns."""
        self._count()
        return [aegis.aes_round(block) for block in read_blocks(arguments, "aes_round")]

    def aes_round_inverse(self, *arguments):
        """For each 16-byte block y in one list, the block x with AESRound(x, 0) == y."""
        self._count()
        return [aegis.aes_round_inverse(block) for block in read_blocks(arguments, "aes_round_inverse")]

    def finish(self, answer):
        ad_b = read_answer(answer)
        return explain(evaluate(ad_b, self._sealed), len(ad_b))


def create_game(exercise="second-context"):
    return Game(exercise)
