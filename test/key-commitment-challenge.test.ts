import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { aegis256Decrypt, aegis256Encrypt, initialize, update, type AegisState } from '../src/aegis';
import { aesRound } from '../src/aes';
import { bytesToHex, concatBytes, hexToBytes } from '../src/bytes';
import {
  AD_BYTES,
  HELPER_CALL_LIMIT,
  KEY_BYTES,
  MAX_ANSWER_BYTES,
  MAX_BLOCKS_PER_CALL,
  MESSAGE_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  aesRoundInverse,
  aesRoundNoKey,
  createKeyCommitmentChallenge,
  evaluateSecondContext,
  explainSecondContext,
  readAssociatedData,
  sealGame,
  stateAfterAd,
  type SealedGame,
} from '../src/challenge/key-commitment';
import published from '../src/commitment-vector.json';

/** RFC 10032 values, and a game sealed and judged by libsodium's AEGIS-256 (see the fixture's computed_with). */
const fixture = JSON.parse(readFileSync(new URL('../python/fixtures/key-commitment.json', import.meta.url), 'utf8')) as {
  aes_round: Record<'in' | 'rk' | 'out', string>;
  update: { S: string[]; M: string; after: string[] };
  rfc_vectors: Record<'name' | 'key' | 'nonce' | 'ad' | 'msg' | 'ct' | 'tag256', string>[];
  game: Record<'key_a' | 'key_b' | 'nonce' | 'ad_a' | 'message' | 'ciphertext' | 'tag' | 'ad_b' | 'ad_b_only_s0', string> & {
    differing_blocks_with_ad_a: number[];
    differing_blocks_only_s0: number[];
    b_accepts: Record<string, boolean>;
  };
};
const g = fixture.game;
const fixed = (changes: Partial<SealedGame> = {}): SealedGame => ({
  keyA: hexToBytes(g.key_a), keyB: hexToBytes(g.key_b), nonce: hexToBytes(g.nonce), adA: hexToBytes(g.ad_a),
  message: hexToBytes(g.message), ciphertext: hexToBytes(g.ciphertext), tag: hexToBytes(g.tag), ...changes,
});
const AD_B = hexToBytes(g.ad_b);
const ONLY_S0 = hexToBytes(g.ad_b_only_s0);

type Info = Record<'key_a' | 'key_b' | 'nonce' | 'ad_a' | 'ciphertext' | 'tag', Uint8Array>;
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info(null) as unknown as Info;

const xor = (...parts: Uint8Array[]): Uint8Array => parts.reduce((out, part) => out.map((value, index) => value ^ part[index]));

/**
 * The worked attack with the lab's own functions: choose S0 after each of six steps so that, from
 * the last block back to the first, every block ends equal to the target. `steps` is 5 for the real
 * attack; 0 is the control, which fixes S0 only.
 */
function steer(start: AegisState, target: AegisState, steps = 5): Uint8Array {
  const run = (firsts: Uint8Array[]) => {
    const states = [start];
    const ad: Uint8Array[] = [];
    for (const first of firsts) {
      const state = states.at(-1)!;
      ad.push(xor(first, aesRoundNoKey(state[5]), state[0]));
      states.push(update(state, ad.at(-1)!));
    }
    return { states, ad: concatBytes(ad) };
  };
  const firsts = Array.from({ length: 6 }, () => new Uint8Array(16));
  for (let k = 0; k < steps; k += 1) {
    const { states } = run(firsts);
    const j = 5 - k;
    let need = target[j];
    for (let i = 6; i > k + 1; i -= 1) need = aesRoundInverse(xor(need, states[i - 1][j - (6 - i)]));
    firsts[k] = need;
  }
  firsts[5] = target[0];
  return run(firsts).ad;
}

const attack = (given: Info, steps = 5): Uint8Array =>
  steer(initialize(given.key_b, given.nonce), stateAfterAd(given.key_a, given.nonce, given.ad_a), steps);

describe('AEGIS key-commitment Challenge', () => {
  it('pins the sizes, the limits and the values that info() discloses', async () => {
    expect([KEY_BYTES, NONCE_BYTES, AD_BYTES, MESSAGE_BYTES, TAG_BYTES]).toEqual([32, 32, 96, 32, 32]);
    expect([MAX_ANSWER_BYTES, HELPER_CALL_LIMIT, MAX_BLOCKS_PER_CALL]).toEqual([1024, 600, 64]);
    const given = await info(createKeyCommitmentChallenge({ sealed: fixed() }));
    expect(Object.keys(given).sort()).toEqual(['ad_a', 'ciphertext', 'key_a', 'key_b', 'nonce', 'tag']);
    expect(Object.fromEntries(Object.entries(given).map(([name, value]) => [name, bytesToHex(value)]))).toEqual({
      key_a: g.key_a, key_b: g.key_b, nonce: g.nonce, ad_a: g.ad_a, ciphertext: g.ciphertext, tag: g.tag,
    });
  });

  it('reproduces the RFC 10032 round, update and 256-bit tags and judges the libsodium game as published', () => {
    const round = fixture.aes_round;
    expect(bytesToHex(xor(aesRoundNoKey(hexToBytes(round.in)), hexToBytes(round.rk)))).toBe(round.out);
    expect(bytesToHex(aesRoundInverse(xor(hexToBytes(round.out), hexToBytes(round.rk))))).toBe(round.in);
    expect(bytesToHex(aesRound(aesRoundInverse(xor(hexToBytes(round.out), hexToBytes(round.rk))), hexToBytes(round.rk)))).toBe(round.out);
    for (let trial = 0; trial < 64; trial += 1) {
      const block = crypto.getRandomValues(new Uint8Array(16));
      expect(aesRoundNoKey(aesRoundInverse(block))).toEqual(block);
    }
    const after = update(fixture.update.S.map(hexToBytes) as AegisState, hexToBytes(fixture.update.M));
    expect(after.map(bytesToHex)).toEqual(fixture.update.after);
    for (const vector of fixture.rfc_vectors) {
      const sealed = aegis256Encrypt(hexToBytes(vector.key), hexToBytes(vector.nonce), hexToBytes(vector.ad), hexToBytes(vector.msg), 32);
      expect(bytesToHex(sealed.ciphertext) + bytesToHex(sealed.tag)).toBe(vector.ct + vector.tag256);
    }

    const sealed = fixed();
    expect(aegis256Encrypt(sealed.keyA, sealed.nonce, sealed.adA, sealed.message, 32)).toEqual({ ciphertext: sealed.ciphertext, tag: sealed.tag });
    const answers: Record<string, Uint8Array> = {
      ad_b: AD_B, ad_a: sealed.adA, ad_b_only_s0: ONLY_S0,
      ad_b_plus_one_byte: concatBytes([AD_B, new Uint8Array(1)]),
      ad_b_first_bit_flipped: Uint8Array.from(AD_B, (value, index) => (index === 0 ? value ^ 1 : value)),
    };
    for (const [name, answer] of Object.entries(answers)) {
      expect(evaluateSecondContext(answer, sealed).bAccepts, name).toBe(g.b_accepts[name]);
      expect(evaluateSecondContext(answer, sealed).won, name).toBe(g.b_accepts[name]);
    }
    expect(evaluateSecondContext(sealed.adA, sealed).differingBlocks).toEqual(g.differing_blocks_with_ad_a);
    expect(evaluateSecondContext(ONLY_S0, sealed).differingBlocks).toEqual(g.differing_blocks_only_s0);
    expect(steer(initialize(sealed.keyB, sealed.nonce), stateAfterAd(sealed.keyA, sealed.nonce, sealed.adA))).toEqual(AD_B);

    // The published pair of contexts from Exhibit 7 also wins when the sender uses a 256-bit tag.
    const [keyA, keyB, nonce, adA, adB] = [published.keyA, published.keyB, published.nonceA, published.adA, published.adB].map(hexToBytes);
    const message = hexToBytes(published.plaintext);
    const paper = { keyA, keyB, nonce, adA, message, ...aegis256Encrypt(keyA, nonce, adA, message, 32) };
    expect(evaluateSecondContext(adB, paper)).toMatchObject({ aAccepts: true, bAccepts: true, differentKeys: true, won: true });
  });

  it('is won by steering in fresh games and never by fixing S0 alone or by the sender\'s own data', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createKeyCommitmentChallenge();
      const outcome = await game.finish(game.parseResult(attack(await info(game))));
      expect(outcome).toMatchObject({ won: true, title: 'Both contexts accepted one ciphertext' });

      const control = createKeyCommitmentChallenge();
      const lost = await control.finish(control.parseResult(attack(await info(control), 0)));
      expect(lost).toMatchObject({ won: false, title: 'Context B refused this ciphertext' });
      expect(lost.detail).toContain('5 of 6 blocks: S1, S2, S3, S4, S5.');

      const starter = createKeyCommitmentChallenge();
      const own = await starter.finish(starter.parseResult((await info(starter)).ad_a));
      expect(own).toMatchObject({ won: false, title: 'Context B refused this ciphertext' });
    }
  });

  it('draws new keys, a new nonce, new associated data and a new message for every game', async () => {
    const [first, second] = [sealGame(), sealGame()];
    for (const name of ['keyA', 'keyB', 'nonce', 'adA', 'message', 'ciphertext', 'tag'] as const) {
      expect(bytesToHex(first[name]), name).not.toBe(bytesToHex(second[name]));
    }
    for (const sealed of [first, second]) {
      expect([sealed.keyA, sealed.keyB, sealed.nonce, sealed.adA, sealed.message, sealed.ciphertext, sealed.tag].map((value) => value.length))
        .toEqual([32, 32, 32, 96, 32, 32, 32]);
      expect(sealed.keyA).not.toEqual(sealed.keyB);
      expect(aegis256Decrypt(sealed.keyA, sealed.nonce, sealed.adA, sealed.ciphertext, sealed.tag, 32)).toEqual(sealed.message);
    }
    // The answer that wins one game loses the next.
    const [one, two] = [createKeyCommitmentChallenge(), createKeyCommitmentChallenge()];
    const answer = attack(await info(one));
    expect((await two.finish(two.parseResult(answer))).won).toBe(false);
  });

  it('needs both acceptances and two different keys, each on its own', () => {
    const conditions = (adB: Uint8Array, sealed: SealedGame) => {
      const { aAccepts, bAccepts, differentKeys, won } = evaluateSecondContext(adB, sealed);
      return { aAccepts, bAccepts, differentKeys, won };
    };
    const all = { aAccepts: true, bAccepts: true, differentKeys: true, won: true };
    expect(conditions(AD_B, fixed())).toEqual(all);
    expect(conditions(fixed().adA, fixed())).toEqual({ ...all, bAccepts: false, won: false });
    // The same key twice: both contexts accept the sender's own data, and that is not a win.
    expect(conditions(fixed().adA, fixed({ keyB: fixed().keyA }))).toEqual({ ...all, differentKeys: false, won: false });
    // A ciphertext that only key B opens: key A must accept it too.
    expect(conditions(AD_B, fixed({ adA: ONLY_S0 }))).toEqual({ ...all, aAccepts: false, won: false });
  });

  it('names the first thing that went wrong in plain words', () => {
    const says = (adB: Uint8Array, sealed = fixed()): string => {
      const { title, detail } = explainSecondContext(evaluateSecondContext(adB, sealed), adB.length);
      return `${title}: ${detail}`;
    };
    expect(says(AD_B)).toBe("Both contexts accepted one ciphertext: Key A with the sender's associated data and key B with your 96 bytes both accepted the same ciphertext and 256-bit tag. After the associated data, the two states were equal in all six blocks.");
    expect(says(fixed().adA)).toBe("Context B refused this ciphertext: After your associated data, key B's state still differs from key A's state in 6 of 6 blocks: S0, S1, S2, S3, S4, S5.");
    expect(says(ONLY_S0)).toContain('in 5 of 6 blocks: S1, S2, S3, S4, S5.');
    expect(says(concatBytes([AD_B, new Uint8Array(1)]))).toBe('Context B refused this ciphertext: The tag also covers the length of the associated data. The sender used 96 bytes, and you returned 97.');
    expect(says(new Uint8Array(0))).toContain('you returned 0.');
    expect(says(AD_B, fixed({ adA: ONLY_S0 }))).toBe("Context A refused the sender's ciphertext: The game's own ciphertext did not open under key A. That is a fault of the game, not of your program.");
    expect(says(fixed().adA, fixed({ keyB: fixed().keyA }))).toBe('Both contexts use the same key: Key commitment asks whether one ciphertext can open under two different keys. Here key A and key B were equal.');
    const broken = { aAccepts: true, bAccepts: false, differentKeys: true, won: false, sameLength: true, differingBlocks: [] };
    expect(explainSecondContext(broken, 96).detail).toBe('Its tag check failed.');
  });

  it('stops the game on a wrong return type, a bad helper call or too many calls', async () => {
    expect(readAssociatedData(AD_B)).toBe(AD_B);
    expect(readAssociatedData(new Uint8Array(MAX_ANSWER_BYTES))).toHaveLength(1024);
    expect(() => readAssociatedData(new Uint8Array(1025))).toThrow('at most 1024 bytes, but you returned 1025');
    expect(() => readAssociatedData(g.ad_b)).toThrow('returned text');
    expect(() => readAssociatedData({ message: AD_B, tag: AD_B })).toThrow('returned two values');
    for (const wrong of [null, undefined, 7, Array.from(AD_B), { ad_b: AD_B }]) {
      expect(() => readAssociatedData(wrong)).toThrow('as one bytes value');
    }

    const block = Uint8Array.from({ length: 16 }, (_, index) => index);
    const calls: [string, unknown, string][] = [
      ['aes_round', block, 'oracle.aes_round takes one list of 16-byte blocks, for example oracle.aes_round([block]).'],
      ['aes_round', [], 'oracle.aes_round needs at least one block in its list.'],
      ['aes_round_inverse', Array(65).fill(block), 'oracle.aes_round_inverse takes at most 64 blocks per call, but you sent 65.'],
      ['aes_round', [block, block.slice(1)], 'oracle.aes_round: block 1 must be 16 bytes, but it has 15.'],
      ['aes_round_inverse', [Array.from(block)], 'oracle.aes_round_inverse: block 0 must be 16 bytes.'],
      ['info', 'key', 'Call oracle.info() with nothing between the parentheses.'],
      ['info', [null, null], 'Call oracle.info() with nothing between the parentheses.'],
    ];
    for (const [method, argument, message] of calls) {
      const game = createKeyCommitmentChallenge({ sealed: fixed() });
      await expect(game.oracles[method](argument)).rejects.toThrow(message);
      await expect(game.oracles.info(null)).rejects.toThrow(/ended/);
    }
    const game = createKeyCommitmentChallenge({ sealed: fixed() });
    expect(await game.oracles.aes_round([block])).toEqual([aesRoundNoKey(block)]);
    expect(await game.oracles.aes_round_inverse(Array(64).fill(aesRoundNoKey(block)))).toEqual(Array(64).fill(block));
    expect(await game.oracles.info([])).toEqual(await game.oracles.info(undefined));

    const busy = createKeyCommitmentChallenge({ sealed: fixed() });
    for (let call = 0; call < HELPER_CALL_LIMIT - 1; call += 1) await busy.oracles.info(null);
    await busy.oracles.aes_round([block]);
    await expect(busy.oracles.aes_round_inverse([block])).rejects.toThrow('at most 600 calls to its public helper oracles');
  });

  it('records both decisions and the differing blocks with the result', async () => {
    const game = createKeyCommitmentChallenge({ sealed: fixed() });
    await game.oracles.aes_round([AD_B.slice(0, 16)]);
    const outcome = await game.finish(game.parseResult(ONLY_S0));
    expect(outcome.record).toEqual({
      exercise: 'second-context',
      key_a: g.key_a,
      key_b: g.key_b,
      nonce: g.nonce,
      ad_a: g.ad_a,
      returned_ad_b: g.ad_b_only_s0,
      ciphertext_and_tag: g.ciphertext + g.tag,
      context_a: 'accepted',
      context_b: 'refused',
      different_keys: true,
      same_length: true,
      differing_blocks: ['S1', 'S2', 'S3', 'S4', 'S5'],
    });
    expect(outcome.queries).toEqual([{ method: 'aes_round (public)', input: g.ad_b.slice(0, 32), output: bytesToHex(aesRoundNoKey(AD_B.slice(0, 16))) }]);
    const won = createKeyCommitmentChallenge({ sealed: fixed() });
    expect((await won.finish(won.parseResult(AD_B))).record).toMatchObject({ context_a: 'accepted', context_b: 'accepted', differing_blocks: [] });
  });
});
