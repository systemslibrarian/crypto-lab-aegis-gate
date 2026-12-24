# AEGIS Gate Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-aegis-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/second_context.py` and read it. It already computes both AEGIS-256 states for you.
2. Run it. It sends the sender's own associated data with the second key, so it wins no games yet.

   ```sh
   python3 run_game.py starters/second_context.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise: one ciphertext, two keys

AEGIS-256 keeps six 16-byte blocks of state, S0 to S5. Each Update runs six AES rounds:
S0 becomes AESRound(S5, S0 xor M), and every other block Si becomes AESRound(S(i-1), Si).
Here AESRound(x, k) means AESRound(x, 0) xor k. A block M of associated data enters through
S0 only. After the associated data, the ciphertext and the tag depend only on the state, the
message and the two lengths.

Every game draws two new different 32-byte keys, a 32-byte nonce, 96 bytes of associated data
for the sender (six blocks) and a 32-byte message. Context A, the sender, seals the message with
key A, the nonce and its associated data, and a 256-bit (32-byte) tag. Context B uses key B and
the same nonce. You know both keys: nothing in this game is secret.

| Your program receives | It must return |
| --- | --- |
| `oracle.info()`: a dictionary with `key_a`, `key_b`, `nonce`, `ad_a`, `ciphertext` and `tag`, all bytes | one bytes value: the associated data for context B |

Two more methods compute one AES round for you, because Python has no AES of its own:

- `oracle.aes_round(blocks)` takes a list of 16-byte blocks and returns a list with
  AESRound(x, 0) for each block x: SubBytes, ShiftRows and MixColumns, with an all-zero round key.
- `oracle.aes_round_inverse(blocks)` undoes it: for each block y it returns the block x with
  AESRound(x, 0) = y.

A list may hold up to 64 blocks. All three methods are free, up to 600 calls in one game
together. You return one answer per game, and it may have at most 1024 bytes. The tag also
covers the length of the associated data, so your answer must have 96 bytes, like the sender's.

You win a game when both contexts accept the same ciphertext and tag: key A with the sender's
associated data, and key B with yours. When context B refuses, the result names the state
blocks that still differ after your associated data. An exception, a wrong return type, a
broken limit or a timeout stops the run as an error. It is never counted as a win.

Predict before you run: how many blocks of associated data does key B need so that its state
can become any state you choose? Does the 256-bit tag change your answer?

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/second_context.py`: the program for you to finish.
- `solutions/second_context.py`: one worked answer. Try it yourself first.
- `oracle.py`: the game, its rules and its limits.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: a small AEGIS-256 and one AES round, written for this game, and the byte helpers
  `xor`, `blocks`, `concat`, `equal`, `complement`, `fill` and `hex`. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

## Where this comes from

RFC 10032, section 9.1.2, says that AEGIS is fully committing only when an attacker cannot choose
the associated data, and that with that ability one can efficiently find several keys that accept
the same ciphertext ([doi:10.17487/RFC10032](https://doi.org/10.17487/RFC10032)). It describes two
fixes for protocols that need commitment: hash the associated data and pass the hash as the
associated data, or feed the associated data into a collision-resistant key derivation function
that makes the key, and leave the associated data empty. The published example in the lab's
Exhibit 7 comes from the paper Key Committing Attacks against AES-based AEAD Schemes (ToSC 2024,
[doi:10.46586/tosc.v2024.i1.135-157](https://doi.org/10.46586/tosc.v2024.i1.135-157)).

The AEGIS-256 code here is a slow teaching copy. Do not use it to protect data.
