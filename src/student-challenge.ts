import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import secondContextSolution from '../python/solutions/second_context.py?raw';
import secondContextStarter from '../python/starters/second_context.py?raw';
import {
  AD_BYTES,
  HELPER_CALL_LIMIT,
  MAX_ANSWER_BYTES,
  MAX_BLOCKS_PER_CALL,
  createKeyCommitmentChallenge,
} from './challenge/key-commitment';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(0); }';

const SUCCESS =
  'Success is the share of fresh games you won. A game counts as won only when this lab’s AEGIS-256 decryption accepts the same ciphertext and 256-bit tag twice: under key A with the sender’s associated data, and under key B with yours. The result is about this teaching implementation. Both keys are public here, so it says nothing about keys that you do not know.';

const READING = [
  { href: 'https://doi.org/10.17487/RFC10032', label: 'RFC 10032, section 9.1.2: committing security' },
  { href: 'https://doi.org/10.46586/tosc.v2024.i1.135-157', label: 'Key Committing Attacks against AES-based AEAD Schemes (ToSC 2024)' },
];

const API_HINT =
  `def forge(oracle) -> bytes. oracle.info() returns a dictionary with key_a, key_b, nonce, ad_a, ciphertext and tag, all bytes. oracle.aes_round(blocks) and oracle.aes_round_inverse(blocks) take a list of up to ${MAX_BLOCKS_PER_CALL} blocks of 16 bytes and return a list. Return the associated data for key B as one bytes value.`;

/** The shared quick reference says that forge() returns m, t. Here it returns one bytes value. */
const QUICK_REFERENCE =
  'Return shape in this lab: <code>forge</code> returns one bytes value, the associated data for key B, for example <code>return ad_b</code>. Do not return a pair. <code>oracle.aes_round([x])[0]</code> is AESRound(x, 0) for one block.';

export const secondContext: StudentExercise<Uint8Array> = {
  id: 'second-context',
  label: 'One ciphertext, two keys: steer the second state',
  description:
    'The sender sealed a message with key A. You know a second key, B. Write associated data that makes key B accept the same ciphertext and tag.',
  inputHint:
    `Return one bytes value: the associated data for key B. It may have at most ${MAX_ANSWER_BYTES} bytes. The tag also covers its length, so it must have ${AD_BYTES} bytes, like the sender’s.`,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: SUCCESS },
  card: {
    construction:
      'AEGIS-256 keeps six blocks of 16 bytes, S0 to S5. Each Update runs six AES rounds: S0 becomes AESRound(S5, S0 xor M), and every other block Si becomes AESRound(S(i-1), Si). Here AESRound(x, k) means AESRound(x, 0) xor k. A block M of associated data enters through S0 only. After the associated data, the ciphertext and the tag depend only on the state, the message and the two lengths.',
    game:
      `Every game draws two new different keys, a nonce, ${AD_BYTES} bytes of associated data for the sender and a message. The sender, context A, seals the message with key A and a 256-bit tag. You know both keys: nothing is secret here. Context B uses key B and the same nonce. Return associated data that makes context B accept the sender’s ciphertext and tag.`,
    budget:
      `info(), aes_round() and aes_round_inverse() are free, up to ${HELPER_CALL_LIMIT} calls in one game together, with at most ${MAX_BLOCKS_PER_CALL} blocks in one list. You get one answer per game.`,
    predict:
      'Before you run anything: how many blocks of associated data does key B need so that its state can become any state you choose? Does the 256-bit tag change your answer?',
    notes: [
      'AESRound(x, 0) is SubBytes, ShiftRows and MixColumns, with an all-zero round key. Each of the three steps can be undone, so the round has an inverse that needs no key.',
      'When context B refuses, the result names the state blocks that still differ after your associated data.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: secondContextStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: secondContextSolution,
    title: 'Fix the blocks from S5 back to S0',
    prediction: 'Every fresh game is won: 100% success. The program makes 90 free calls.',
    explanation:
      'The associated data sets only S0, but each Update passes every block on to the next one through an AES round. After six blocks of associated data, S5 depends only on the first block, S4 only on the first two, and so on. The program chooses the first block so that S5 ends equal to the sender’s S5, using the inverse round to walk back along the chain. Then it chooses the second block for S4, and so on, until the last block sets S0 directly. Equal states after associated data of equal length give the same keystream and the same tag, so key B accepts the ciphertext. A longer tag does not help, because both contexts compute exactly the same tag. RFC 10032, section 9.1.2, gives two fixes for protocols that need commitment. The first: hash the associated data and pass the hash as the associated data. Then the absorbed bytes are a hash value that you cannot choose block by block. The second: feed the associated data into a collision-resistant key derivation function and leave the associated data empty. Then the key itself depends on the associated data.',
  },
  createGame: () => createKeyCommitmentChallenge(),
};

export function mountAegisChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [secondContext],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make a second key accept the same AEGIS-256 ciphertext and tag, by writing its associated data.',
    intro:
      'Exhibit 7 showed one published example: two fixed keys that accept the same ciphertext. Now you build such a pair yourself, with two keys that change in every game. Your program receives both keys, the nonce, the sender’s associated data, the ciphertext and its tag, and returns associated data for the second key. You win when the lab’s real decryption accepts the same ciphertext under both keys.',
    rules:
      `Every game draws two new keys, a new nonce, new associated data for the sender and a new message. You win when context A (key A with the sender’s associated data) and context B (key B with your associated data) both accept the ciphertext and its 256-bit tag. The calls info(), aes_round() and aes_round_inverse() are free, up to ${HELPER_CALL_LIMIT} in one game, with at most ${MAX_BLOCKS_PER_CALL} blocks per list. An exception, a wrong return type, a broken limit or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the calls your program made in the last game and what the two decryptions decided. Both keys are public in this game.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Predict how many blocks of associated data you need to move key B’s state to any state you choose, and whether the 256-bit tag matters.',
        'Run the starter without changing it. Read which blocks differ, and explain why context B refuses.',
        'Write a version that chooses only the last of the six blocks, so that S0 ends equal. Explain why context B still refuses.',
        'Write the full attack and compare your measured success with your prediction.',
        'Read RFC 10032, section 9.1.2. Explain in one sentence why hashing the associated data first stops this attack.',
      ],
      handIn: 'Hand in your program, the exported results and your sentences for steps 2, 3 and 5.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'aegis-gate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'aegis-gate-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').startsWith('Return shapes:')) item.innerHTML = QUICK_REFERENCE;
      }
    },
  });
}
