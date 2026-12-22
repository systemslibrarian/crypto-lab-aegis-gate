/**
 * Challenge game: make a second AEGIS-256 context accept the ciphertext that the first one made.
 *
 * Every game draws two new keys, a nonce, 96 bytes of associated data for the sender and a
 * message, and seals the message with the lab's own AEGIS-256 code and a 256-bit tag. Both
 * keys are public: this is the known-key setting of key commitment, where the question is
 * whether a valid ciphertext names one key. The student returns associated data for the second
 * key. The answer is judged by the lab's real decryption under both contexts. The game adds
 * only the inverse of the AES round, which the lab does not have, as a free helper.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { absorb, aegis256Decrypt, aegis256Encrypt, initialize, type AegisState } from '../aegis';
import { SBOX, aesRound, gmul } from '../aes';
import { bytesToHex, concatBytes, padBlock } from '../bytes';

export const KEY_BYTES = 32;
export const NONCE_BYTES = 32;
/** The sender's associated data: six 16-byte blocks, one for each block of the state. */
export const AD_BYTES = 96;
export const MESSAGE_BYTES = 32;
/** The game uses the 256-bit tag, the longer of the two that RFC 10032 allows. */
export const TAG_BYTES = 32;
/** The longest associated data that an answer may have. */
export const MAX_ANSWER_BYTES = 1024;
/** Calls to info(), aes_round() and aes_round_inverse() together, in one game. */
export const HELPER_CALL_LIMIT = 600;
export const MAX_BLOCKS_PER_CALL = 64;

const ZERO_BLOCK = new Uint8Array(16);

/** AESRound(x, 0): SubBytes, ShiftRows and MixColumns, with no round key. */
export function aesRoundNoKey(block: Uint8Array): Uint8Array {
  return aesRound(block, ZERO_BLOCK);
}

const INVERSE_SBOX = new Uint8Array(256);
for (let value = 0; value < 256; value += 1) INVERSE_SBOX[SBOX[value]] = value;

/** The inverse of AESRound(x, 0): InvMixColumns, then InvShiftRows, then InvSubBytes. */
export function aesRoundInverse(block: Uint8Array): Uint8Array {
  const unmixed = new Uint8Array(16);
  for (let column = 0; column < 16; column += 4) {
    const [a, b, c, d] = [block[column], block[column + 1], block[column + 2], block[column + 3]];
    unmixed[column] = gmul(a, 14) ^ gmul(b, 11) ^ gmul(c, 13) ^ gmul(d, 9);
    unmixed[column + 1] = gmul(a, 9) ^ gmul(b, 14) ^ gmul(c, 11) ^ gmul(d, 13);
    unmixed[column + 2] = gmul(a, 13) ^ gmul(b, 9) ^ gmul(c, 14) ^ gmul(d, 11);
    unmixed[column + 3] = gmul(a, 11) ^ gmul(b, 13) ^ gmul(c, 9) ^ gmul(d, 14);
  }
  const out = new Uint8Array(16);
  // ShiftRows moved byte (row r, column c + r) to (row r, column c); move it back.
  for (let index = 0; index < 16; index += 1) {
    const row = index % 4;
    const column = ((index >> 2) + row) % 4;
    out[column * 4 + row] = INVERSE_SBOX[unmixed[index]];
  }
  return out;
}

/** Everything one game draws, and the sender's sealed message. */
export interface SealedGame {
  readonly keyA: Uint8Array;
  readonly keyB: Uint8Array;
  readonly nonce: Uint8Array;
  readonly adA: Uint8Array;
  readonly message: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly tag: Uint8Array;
}

const random = (length: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(length));
const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((value, index) => value === b[index]);

/** Two new different keys, a nonce, the sender's associated data and message, sealed by the lab's encryptor. */
export function sealGame(): SealedGame {
  const keyA = random(KEY_BYTES);
  let keyB = random(KEY_BYTES);
  while (sameBytes(keyA, keyB)) keyB = random(KEY_BYTES);
  const nonce = random(NONCE_BYTES);
  const adA = random(AD_BYTES);
  const message = random(MESSAGE_BYTES);
  const { ciphertext, tag } = aegis256Encrypt(keyA, nonce, adA, message, TAG_BYTES);
  return { keyA, keyB, nonce, adA, message, ciphertext, tag };
}

/** The lab's real state after Init(key, nonce) and Absorb of every associated-data block. */
export function stateAfterAd(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array): AegisState {
  let state = initialize(key, nonce);
  for (let offset = 0; offset < ad.length; offset += 16) state = absorb(state, padBlock(ad.slice(offset, offset + 16)));
  return state;
}

export interface SecondContextEvaluation {
  /** Key A with the sender's associated data accepts the ciphertext and tag. */
  readonly aAccepts: boolean;
  /** Key B with the returned associated data accepts the same ciphertext and tag. */
  readonly bAccepts: boolean;
  /** The two contexts use different keys. */
  readonly differentKeys: boolean;
  readonly won: boolean;
  /** Diagnostics for the explanation; never part of the win. */
  readonly sameLength: boolean;
  /** The blocks S0 to S5 in which B's state after its associated data differs from A's. */
  readonly differingBlocks: readonly number[];
}

/** Run the lab's decryption under both contexts and state each win condition separately. */
export function evaluateSecondContext(adB: Uint8Array, sealed: SealedGame): SecondContextEvaluation {
  const aAccepts = aegis256Decrypt(sealed.keyA, sealed.nonce, sealed.adA, sealed.ciphertext, sealed.tag, TAG_BYTES) !== null;
  const bAccepts = aegis256Decrypt(sealed.keyB, sealed.nonce, adB, sealed.ciphertext, sealed.tag, TAG_BYTES) !== null;
  const differentKeys = !sameBytes(sealed.keyA, sealed.keyB);
  const stateA = stateAfterAd(sealed.keyA, sealed.nonce, sealed.adA);
  const stateB = stateAfterAd(sealed.keyB, sealed.nonce, adB);
  const differingBlocks = [0, 1, 2, 3, 4, 5].filter((index) => !sameBytes(stateA[index], stateB[index]));
  return {
    aAccepts,
    bAccepts,
    differentKeys,
    won: aAccepts && bAccepts && differentKeys,
    sameLength: adB.length === sealed.adA.length,
    differingBlocks,
  };
}

const blockNames = (indices: readonly number[]): string => indices.map((index) => `S${index}`).join(', ');

/** Say what happened in plain words, naming the first condition that failed. */
export function explainSecondContext(result: SecondContextEvaluation, adBLength: number): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Both contexts accepted one ciphertext',
      detail: `Key A with the sender's associated data and key B with your ${adBLength} bytes both accepted the same ciphertext and 256-bit tag. After the associated data, the two states were equal in all six blocks.`,
    };
  }
  if (!result.aAccepts) {
    return {
      title: "Context A refused the sender's ciphertext",
      detail: "The game's own ciphertext did not open under key A. That is a fault of the game, not of your program.",
    };
  }
  if (!result.differentKeys) {
    return {
      title: 'Both contexts use the same key',
      detail: 'Key commitment asks whether one ciphertext can open under two different keys. Here key A and key B were equal.',
    };
  }
  if (!result.sameLength) {
    return {
      title: 'Context B refused this ciphertext',
      detail: `The tag also covers the length of the associated data. The sender used ${AD_BYTES} bytes, and you returned ${adBLength}.`,
    };
  }
  if (result.differingBlocks.length > 0) {
    return {
      title: 'Context B refused this ciphertext',
      detail: `After your associated data, key B's state still differs from key A's state in ${result.differingBlocks.length} of 6 blocks: ${blockNames(result.differingBlocks)}.`,
    };
  }
  return { title: 'Context B refused this ciphertext', detail: 'Its tag check failed.' };
}

/** The answer is one bytes value: the associated data for context B. */
export function readAssociatedData(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length > MAX_ANSWER_BYTES) {
      throw new Error(`Wrong length: the associated data may have at most ${MAX_ANSWER_BYTES} bytes, but you returned ${raw.length}.`);
    }
    return raw;
  }
  if (typeof raw === 'string') {
    throw new Error('forge(oracle) returned text. Return the associated data for context B as bytes, for example bytes.fromhex(text).');
  }
  if (raw !== null && typeof raw === 'object' && !Array.isArray(raw) && Object.keys(raw).sort().join() === 'message,tag') {
    throw new Error('forge(oracle) returned two values. Return only the associated data for context B, as one bytes value: return ad_b');
  }
  throw new Error('forge(oracle) must return the associated data for context B as one bytes value.');
}

/** One list of 16-byte blocks, as aes_round and aes_round_inverse take it. */
export function readBlocks(argument: unknown, method: string): Uint8Array[] {
  if (!Array.isArray(argument)) {
    throw new Error(`oracle.${method} takes one list of 16-byte blocks, for example oracle.${method}([block]).`);
  }
  if (argument.length === 0) throw new Error(`oracle.${method} needs at least one block in its list.`);
  if (argument.length > MAX_BLOCKS_PER_CALL) {
    throw new Error(`oracle.${method} takes at most ${MAX_BLOCKS_PER_CALL} blocks per call, but you sent ${argument.length}.`);
  }
  return argument.map((block: unknown, index) => {
    if (!(block instanceof Uint8Array) || block.length !== 16) {
      throw new Error(`oracle.${method}: block ${index} must be 16 bytes${block instanceof Uint8Array ? `, but it has ${block.length}` : ''}.`);
    }
    return block;
  });
}

export interface KeyCommitmentOptions {
  /** A fixed game for tests. Real games always draw new values. */
  readonly sealed?: SealedGame;
}

/** One fresh game for the browser Challenge. */
export function createKeyCommitmentChallenge(options: KeyCommitmentOptions = {}): StudentGame<Uint8Array> {
  const sealed = options.sealed ?? sealGame();
  const info = (): WireValue => ({
    key_a: sealed.keyA.slice(),
    key_b: sealed.keyB.slice(),
    nonce: sealed.nonce.slice(),
    ad_a: sealed.adA.slice(),
    ciphertext: sealed.ciphertext.slice(),
    tag: sealed.tag.slice(),
  });

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: HELPER_CALL_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info();
        },
      },
      aes_round: {
        counted: false,
        run: (argument: unknown): WireValue => readBlocks(argument, 'aes_round').map(aesRoundNoKey),
      },
      aes_round_inverse: {
        counted: false,
        run: (argument: unknown): WireValue => readBlocks(argument, 'aes_round_inverse').map(aesRoundInverse),
      },
    },
    parseResult: readAssociatedData,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateSecondContext(answer, sealed);
      return {
        won: result.won,
        ...explainSecondContext(result, answer.length),
        record: {
          exercise: 'second-context',
          key_a: bytesToHex(sealed.keyA),
          key_b: bytesToHex(sealed.keyB),
          nonce: bytesToHex(sealed.nonce),
          ad_a: bytesToHex(sealed.adA),
          returned_ad_b: bytesToHex(answer),
          ciphertext_and_tag: bytesToHex(concatBytes([sealed.ciphertext, sealed.tag])),
          context_a: result.aAccepts ? 'accepted' : 'refused',
          context_b: result.bAccepts ? 'accepted' : 'refused',
          different_keys: result.differentKeys,
          same_length: result.sameLength,
          differing_blocks: result.differingBlocks.map((index) => `S${index}`),
        },
      };
    },
  });
}
