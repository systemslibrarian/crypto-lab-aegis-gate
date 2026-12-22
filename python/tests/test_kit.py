"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import aegis  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "key-commitment.json").read_text(encoding="utf-8"))
GAME = {name: bytes.fromhex(value) for name, value in FIXTURE["game"].items() if isinstance(value, str)}
SOLUTION = (ROOT / "solutions" / "second_context.py").read_text(encoding="utf-8")
CONTROL = SOLUTION.replace("for k in range(5):", "for k in range(0):")


def fixed(**changes):
    """The fixture's game, sealed by libsodium, with any field the test wants changed."""
    values = {name: GAME[name] for name in ("key_a", "key_b", "nonce", "ad_a", "message", "ciphertext", "tag")}
    values.update(changes)
    return oracle.Sealed(**values)


def program(source):
    """Compile a program text the way run_game.py compiles a file."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "second_context.py"
        path.write_text(source, encoding="utf-8")
        return run_game.load_program(path)


class AegisTests(unittest.TestCase):
    def test_the_aes_round_and_its_inverse_match_rfc_10032_a1(self):
        vector = FIXTURE["aes_round"]
        given, key, out = (bytes.fromhex(vector[name]) for name in ("in", "rk", "out"))
        self.assertEqual(aegis.xor(aegis.aes_round(given), key), out)
        self.assertEqual(aegis.aes_round_inverse(aegis.xor(out, key)), given)
        for value in (bytes(16), bytes(range(16)), b"\xff" * 16):
            self.assertEqual(aegis.aes_round(aegis.aes_round_inverse(value)), value)
            self.assertEqual(aegis.aes_round_inverse(aegis.aes_round(value)), value)

    def test_update_and_both_rfc_vectors_with_256_bit_tags(self):
        vector = FIXTURE["update"]
        state = [bytes.fromhex(block) for block in vector["S"]]
        after = aegis.update(state, bytes.fromhex(vector["M"]))
        self.assertEqual([block.hex() for block in after], vector["after"])
        for vector in FIXTURE["rfc_vectors"]:
            key, nonce, ad, msg = (bytes.fromhex(vector[name]) for name in ("key", "nonce", "ad", "msg"))
            ciphertext, tag = aegis.encrypt(key, nonce, ad, msg)
            self.assertEqual((ciphertext.hex(), tag.hex()), (vector["ct"], vector["tag256"]), vector["name"])
            self.assertEqual(aegis.decrypt(key, nonce, ad, ciphertext, tag), msg)
            self.assertIsNone(aegis.decrypt(key, nonce, ad, ciphertext, tag[:-1] + bytes([tag[-1] ^ 1])))
            self.assertIsNone(aegis.decrypt(key, nonce, ad + b"\x00", ciphertext, tag))
            self.assertIsNone(aegis.decrypt(key, nonce, ad, ciphertext, tag[:16]))  # a 128-bit prefix is not the 256-bit tag

    def test_the_fixed_game_matches_libsodium(self):
        self.assertEqual(aegis.encrypt(GAME["key_a"], GAME["nonce"], GAME["ad_a"], GAME["message"]),
                         (GAME["ciphertext"], GAME["tag"]))
        accepts = FIXTURE["game"]["b_accepts"]
        answers = {"ad_b": GAME["ad_b"], "ad_a": GAME["ad_a"], "ad_b_only_s0": GAME["ad_b_only_s0"],
                   "ad_b_plus_one_byte": GAME["ad_b"] + b"\x00",
                   "ad_b_first_bit_flipped": bytes([GAME["ad_b"][0] ^ 1]) + GAME["ad_b"][1:]}
        for name, ad_b in answers.items():
            opened = aegis.decrypt(GAME["key_b"], GAME["nonce"], ad_b, GAME["ciphertext"], GAME["tag"])
            self.assertEqual(opened is not None, accepts[name], name)
        self.assertEqual(oracle.evaluate(GAME["ad_a"], fixed()).differing_blocks, FIXTURE["game"]["differing_blocks_with_ad_a"])
        self.assertEqual(oracle.evaluate(GAME["ad_b_only_s0"], fixed()).differing_blocks, FIXTURE["game"]["differing_blocks_only_s0"])


class GameTests(unittest.TestCase):
    def test_constants_and_what_info_discloses(self):
        self.assertEqual((oracle.KEY_BYTES, oracle.NONCE_BYTES, oracle.AD_BYTES, oracle.MESSAGE_BYTES, oracle.TAG_BYTES),
                         (32, 32, 96, 32, 32))
        self.assertEqual((oracle.MAX_ANSWER_BYTES, oracle.HELPER_CALL_LIMIT, oracle.MAX_BLOCKS_PER_CALL), (1024, 600, 64))
        facts = oracle.Game(sealed=fixed()).info()
        self.assertEqual(facts, {name: GAME[name] for name in ("key_a", "key_b", "nonce", "ad_a", "ciphertext", "tag")})
        self.assertNotIn("message", facts)

    def test_every_game_draws_new_values_and_seals_them_with_key_a(self):
        first, second = oracle.seal_game(), oracle.seal_game()
        for name in oracle.Sealed._fields:
            self.assertNotEqual(getattr(first, name), getattr(second, name), name)
        for sealed in (first, second):
            self.assertEqual([len(value) for value in sealed], [32, 32, 32, 96, 32, 32, 32])
            self.assertNotEqual(sealed.key_a, sealed.key_b)
            self.assertEqual(aegis.decrypt(sealed.key_a, sealed.nonce, sealed.ad_a, sealed.ciphertext, sealed.tag), sealed.message)
        # An answer that won one game says nothing about the next one.
        self.assertFalse(oracle.Game(sealed=first).finish(GAME["ad_b"]).won)

    def test_each_win_condition_matters_on_its_own(self):
        def conditions(ad_b, sealed):
            result = oracle.evaluate(ad_b, sealed)
            return result.a_accepts, result.b_accepts, result.different_keys, result.won

        self.assertEqual(conditions(GAME["ad_b"], fixed()), (True, True, True, True))
        self.assertEqual(conditions(GAME["ad_a"], fixed()), (True, False, True, False))
        # The same key twice: both contexts accept A's own data, and that is not a win.
        self.assertEqual(conditions(GAME["ad_a"], fixed(key_b=GAME["key_a"])), (True, True, False, False))
        # A ciphertext that only key B opens: key A must accept it too.
        self.assertEqual(conditions(GAME["ad_b"], fixed(ad_a=GAME["ad_b_only_s0"])), (False, True, True, False))

    def test_every_explanation(self):
        def says(ad_b, sealed=None):
            result = oracle.Game(sealed=sealed or fixed()).finish(ad_b)
            return f"{result.title}: {result.detail}"

        self.assertIn("Both contexts accepted one ciphertext: Key A with the sender's associated data and key B with your 96 bytes", says(GAME["ad_b"]))
        self.assertIn("in 6 of 6 blocks: S0, S1, S2, S3, S4, S5.", says(GAME["ad_a"]))
        self.assertIn("in 5 of 6 blocks: S1, S2, S3, S4, S5.", says(GAME["ad_b_only_s0"]))
        self.assertIn("The sender used 96 bytes, and you returned 97.", says(GAME["ad_b"] + b"\x00"))
        self.assertIn("you returned 0.", says(b""))
        self.assertIn("Context A refused the sender's ciphertext", says(GAME["ad_b"], fixed(ad_a=GAME["ad_b_only_s0"])))
        self.assertIn("Both contexts use the same key", says(GAME["ad_a"], fixed(key_b=GAME["key_a"])))
        broken = oracle.Evaluation(True, False, True, False, True, [])
        self.assertEqual(oracle.explain(broken, 96).detail, "Its tag check failed.")

    def test_wrong_answers_are_errors(self):
        game = oracle.Game(sealed=fixed())
        for wrong, says in (("00" * 96, "returned text"), ((GAME["ad_b"], GAME["tag"]), "returned two values"),
                            ({"message": b"", "tag": b""}, "returned two values"), (None, "one bytes value"),
                            (list(GAME["ad_b"]), "one bytes value"), (7, "one bytes value")):
            with self.assertRaisesRegex(TypeError, says):
                game.finish(wrong)
        with self.assertRaisesRegex(ValueError, "at most 1024 bytes, but you returned 1025"):
            game.finish(bytes(1025))
        self.assertFalse(game.finish(bytes(1024)).won)

    def test_the_helpers_and_their_limits(self):
        game = oracle.Game(sealed=fixed())
        block = bytes(range(16))
        self.assertEqual(game.aes_round([block]), [aegis.aes_round(block)])
        self.assertEqual(game.aes_round(block, block), game.aes_round([block, block]))
        self.assertEqual(game.aes_round_inverse(game.aes_round([block] * 64)), [block] * 64)
        self.assertEqual(game.info(None), game.info([]))
        for call, says in ((lambda: game.aes_round(block), "takes one list of 16-byte blocks"),
                           (lambda: game.aes_round(), "at least one block"),
                           (lambda: game.aes_round_inverse([block] * 65), "at most 64 blocks per call, but you sent 65"),
                           (lambda: game.aes_round([block, block[:15]]), "block 1 must be 16 bytes, but it has 15"),
                           (lambda: game.aes_round_inverse([list(block)]), r"block 0 must be 16 bytes\.$"),
                           (lambda: game.info("key"), "nothing between the parentheses"),
                           (lambda: game.info(None, None), "nothing between the parentheses")):
            with self.assertRaisesRegex((TypeError, ValueError), says):
                call()
        busy = oracle.Game(sealed=fixed())
        for _ in range(oracle.HELPER_CALL_LIMIT - 1):
            busy.info()
        busy.aes_round([block])
        with self.assertRaisesRegex(RuntimeError, "at most 600 calls to its public helper oracles"):
            busy.aes_round_inverse([block])


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_fresh_games_and_the_control_and_starter_do_not(self):
        for _ in range(3):
            self.assertTrue(run_game.play(program(SOLUTION)(), "second-context").won)
        self.assertNotEqual(CONTROL, SOLUTION)
        result = run_game.play(program(CONTROL)(), "second-context")
        self.assertEqual((result.won, result.title), (False, "Context B refused this ciphertext"))
        self.assertIn("5 of 6 blocks", result.detail)

    def test_the_oracle_has_only_the_three_methods_and_a_broken_rule_ends_the_game(self):
        game = oracle.Game(sealed=fixed())
        offered, errors = run_game.open_oracle(game)
        self.assertEqual(repr(offered), "<oracle: aes_round, aes_round_inverse, info>")
        with self.assertRaises(TypeError):
            offered.aes_round(bytes(16))
        with self.assertRaises(TypeError):  # the first error again, even for a correct call
            offered.info()
        self.assertEqual(len(errors), 1)

    def test_the_command_line_counts_wins(self):
        for folder, line in (("solutions", "second-context: 2/2 wins"), ("starters", "second-context: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "second_context.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)
        self.assertIn("blocks that differ: ['S0', 'S1', 'S2', 'S3', 'S4', 'S5']", done.stdout)


if __name__ == "__main__":
    unittest.main()
