/*
 * AmnesicWallet — test suite for src/core.js
 *
 * These tests import the real application core, bundled with the same
 * esbuild options (and the same slip39 shims) used for the published file.
 * Every expected value comes from outside this project:
 *
 *   bip39.json          official BIP-39 vectors (trezor/python-mnemonic)
 *   slip10-ed25519.json official SLIP-10 ed25519 vectors
 *   slip39.json         official SLIP-39 vectors (trezor/python-shamir-mnemonic)
 *   addresses.json      addresses, xpubs and vaults computed with bip_utils and
 *                       embit (Python), independently of this code
 *   paths.json          addresses at many derivation paths, accounts and change
 *                       branches, and from account xpubs / ypubs / zpubs,
 *                       computed with bip_utils and embit (Python)
 *   shamir-compat.json  parts made by version 1.0.1, which must keep working
 *   electrum.json       Electrum seeds: Electrum's own test values, and more
 *                       addresses computed with Python (hashlib, bip_utils)
 *
 * Private keys are checked against the published BIP-84/86 examples and,
 * everywhere else, by recomputing each address from its private key.
 *
 * plus the published examples of BIP-84/86/49/44, EIP-55 and BIP-380.
 * Run with `npm test`.
 */
import {
  WORD_OPTIONS, ENT_BYTES, toHex, normalizeWords, statisticalChecks, combineEntropy,
  createMouseCollector, createTypingCollector, diceRollsNeeded, diceBytesFrom,
  GF, shamirSplit, shamirCombine, verificationCode, classicSplit,
  btcAddressFromPubkey, deriveBTC, deriveBTCMany, btcAccountInfo, descriptorChecksum,
  toChecksumAddress, deriveAll, slip10Ed25519, deriveMultisigXpub, normalizeXpub,
  multisigAddress, isSlip39Passphrase, slip39Create, slip39Recover, metalRows,
  entropyToMnemonic, mnemonicToEntropy, mnemonicToSeedSync, validateMnemonic, wordlist, HDKey,
  parsePath, addressAtPath, DERIVATIONS, deriveWith, derivationChoices, hasAccounts, fillPath, addressKind, findAddress, suggestWords, diagnoseMnemonic,
  readPublicKey, addressesFromXpub, xpubDescriptor, KeyError,
  electrumNormalize, electrumSeedType, electrumSeed, electrumWallet, findElectrumAddress,
  toWIF, privateKeyText,
} from '../src/core.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { keccak_256 as keccak } from '@noble/hashes/sha3.js';
import { ripemd160 as ripemd } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58, createBase58check } from '@scure/base';

import BIP39 from './vectors/bip39.json';
import SLIP10 from './vectors/slip10-ed25519.json';
import SLIP39 from './vectors/slip39.json';
import ADDR from './vectors/addresses.json';
import COMPAT from './vectors/shamir-compat.json';
import PATHS from './vectors/paths.json';
import ELECTRUM from './vectors/electrum.json';

/* ── tiny harness ─────────────────────────────────────────────── */
let passed = 0, failed = 0, section = '', failedAtStart = 0;
const failures = [];
function group(name) { section = name; failedAtStart = failed; console.log('\n' + name); }
function check(cond, what) {
  if (cond) { passed++; return; }
  failed++;
  failures.push(`${section} › ${what}`);
  if (failures.length <= 40) console.log('  ✗ ' + what);
}
function eq(actual, expected, what) {
  check(actual === expected, `${what}\n      expected ${expected}\n      got      ${actual}`);
}
function throws(fn, what, test) {
  try { fn(); } catch (e) { check(!test || test(e), `${what} (wrong error: ${e && (e.code || e.message)})`); return; }
  check(false, `${what} (no error raised)`);
}
function done(label) { console.log(failed === failedAtStart ? `  ✓ ${label}` : `  ✗ ${label}: ${failed - failedAtStart} failed`); }

const hex = (h) => Uint8Array.from(h.match(/../g) || [], (b) => parseInt(b, 16));
const b58c = createBase58check(sha256);
const combos = (arr, k, start = 0, acc = [], out = []) => {
  if (acc.length === k) { out.push(acc.slice()); return out; }
  for (let i = start; i < arr.length; i++) { acc.push(arr[i]); combos(arr, k, i + 1, acc, out); acc.pop(); }
  return out;
};
/* Deterministic byte stream, for tests that must not depend on luck. */
function seededRng(seed) {
  let state = sha256(new TextEncoder().encode('test-rng/' + seed));
  let pool = [];
  return (buf) => {
    for (let i = 0; i < buf.length; i++) {
      if (!pool.length) { state = sha256(state); pool = Array.from(state); }
      buf[i] = pool.shift();
    }
    return buf;
  };
}

/* ════════════════════════════════════════════════════════════════ */
group('BIP-39 — official vectors (passphrase "TREZOR")');
for (const [entHex, mnemonic, seedHex, xprv] of BIP39) {
  eq(entropyToMnemonic(hex(entHex), wordlist), mnemonic, `entropy → words ${entHex}`);
  eq(toHex(mnemonicToEntropy(mnemonic, wordlist)), entHex, `words → entropy ${entHex}`);
  const seed = mnemonicToSeedSync(mnemonic, 'TREZOR');
  eq(toHex(seed), seedHex, `seed ${entHex}`);
  eq(HDKey.fromMasterSeed(seed).privateExtendedKey, xprv, `root xprv ${entHex}`);
}
check(!validateMnemonic('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon', wordlist),
  'a wrong checksum word is rejected');
eq(normalizeWords('  Abandon\n ABOUT\t zoo '), 'abandon about zoo', 'typed words are normalised');
check(WORD_OPTIONS.every((w) => ENT_BYTES[w] * 8 === (w * 11 * 32) / 33), 'word counts match entropy lengths');
done(`${BIP39.length} vectors`);

/* ════════════════════════════════════════════════════════════════ */
group('Bitcoin — published examples of BIP-44/49/84/86');
{
  const seed = mnemonicToSeedSync('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', '');
  const master = HDKey.fromMasterSeed(seed);
  eq(deriveBTC(master, 'native').address, 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'BIP-84 first address');
  eq(deriveBTC(master, 'taproot').address, 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', 'BIP-86 first address');
  eq(deriveBTC(master, 'p2sh').address, '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf', 'BIP-49 first address');
  eq(deriveBTC(master, 'legacy').address, '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', 'BIP-44 first address');
  eq(deriveBTC(master, 'native').path, "m/84'/0'/0'/0/0", 'BIP-84 path');
  eq(deriveBTC(master, 'unknown-format').btcFormat, 'native', 'an unknown format falls back to Native SegWit');
  done('4 standards');
}

/* ════════════════════════════════════════════════════════════════ */
group('All networks — values computed independently with bip_utils / embit');
{
  let n = 0;
  for (const v of ADDR.seeds) {
    const seed = mnemonicToSeedSync(v.mnemonic, v.passphrase);
    eq(toHex(seed), v.seed, `seed of "${v.mnemonic.slice(0, 20)}…" / "${v.passphrase}"`);
    const master = HDKey.fromMasterSeed(seed);
    for (const fmt of ['legacy', 'p2sh', 'native', 'taproot']) {
      const many = deriveBTCMany(master, fmt, 0, v.btc[fmt].length);
      v.btc[fmt].forEach((a, i) => { eq(many[i].address, a, `BTC ${fmt} #${i}`); n++; });
      const acct = btcAccountInfo(seed, fmt);
      eq(acct.xpub, v.xpub[fmt], `account xpub ${fmt}`);
      eq(acct.fingerprint, v.fingerprint, 'master fingerprint');
      const [body, sum] = acct.descriptor.split('#');
      eq(descriptorChecksum(body), sum, `descriptor checksum ${fmt}`);
      check(body.includes(`[${v.fingerprint}/`) && body.includes(v.xpub[fmt]), `descriptor carries origin and xpub (${fmt})`);
    }
    const all = deriveAll(seed, ['btc', 'eth', 'trx', 'sol'], 'native');
    eq(all.btc.address, v.btc.native[0], 'deriveAll BTC');
    eq(all.eth.address, v.eth, 'Ethereum (EIP-55)');
    eq(all.trx.address, v.trx, 'TRON');
    eq(all.sol.address, v.sol, 'Solana');
    const ms = deriveMultisigXpub(seed);
    eq(ms.xpub, v.multisigXpub, 'BIP-48 multisig xpub');
    eq(ms.fingerprint, v.fingerprint, 'BIP-48 fingerprint');
    eq(normalizeXpub(v.multisigZpub), v.multisigXpub, 'Zpub accepted and read as the same key');
    n += 6;
  }
  done(`${ADDR.seeds.length} seeds, ${n} addresses and keys`);
}

/* ════════════════════════════════════════════════════════════════ */
group('Ethereum — EIP-55 examples');
for (const a of ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
  '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB', '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb']) {
  eq(toChecksumAddress(a.toLowerCase()), a, 'checksum of ' + a);
}
throws(() => toChecksumAddress('0x1234'), 'a short address is refused');
done('4 examples');

/* ════════════════════════════════════════════════════════════════ */
group('Solana — SLIP-10 ed25519 official vectors');
for (const v of SLIP10) {
  for (const c of v.chains) {
    const r = slip10Ed25519(hex(v.seed), c.path);
    eq(toHex(r.key), c.private, `private key m/${c.path.join("'/")}${c.path.length ? "'" : ''}`);
    eq(toHex(r.chainCode), c.chainCode, `chain code m/${c.path.join("'/")}${c.path.length ? "'" : ''}`);
  }
}
throws(() => slip10Ed25519(new Uint8Array(32), [0x80000000]), 'an index already hardened is refused');
done(`${SLIP10.length} seeds`);

/* ════════════════════════════════════════════════════════════════ */
group('Descriptors — BIP-380 checksum');
eq(descriptorChecksum('raw(deadbeef)'), '89f8spxm', 'BIP-380 example');
throws(() => descriptorChecksum('raw(dead€)'), 'a character outside the descriptor alphabet is refused');
done('checksum');

/* ════════════════════════════════════════════════════════════════ */
group('Multisig — vaults computed with embit, and every refusal');
{
  for (const v of ADDR.vaults) {
    eq(multisigAddress(v.xpubs, v.m, 0).address, v.address0, `${v.m} of ${v.xpubs.length}, address 0`);
    eq(multisigAddress(v.xpubs, v.m, 5).address, v.address5, `${v.m} of ${v.xpubs.length}, address 5`);
    const reversed = multisigAddress([...v.xpubs].reverse(), v.m, 0);
    eq(reversed.address, v.address0, 'key order does not matter (BIP-67)');
    const [body, sum] = reversed.descriptor.split('#');
    eq(descriptorChecksum(body), sum, 'vault descriptor checksum');
  }
  const seeds = ADDR.seeds.filter((s) => s.passphrase === '').map((s) => mnemonicToSeedSync(s.mnemonic, ''));
  const keys = seeds.slice(0, 3).map(deriveMultisigXpub);
  const withOrigin = multisigAddress(keys, 2);
  check(keys.every((k) => withOrigin.descriptor.includes(`[${k.fingerprint}/48h/0h/0h/2h]${k.xpub}/0/*`)), 'descriptor carries each key origin');
  eq(withOrigin.address, multisigAddress(keys.map((k) => k.xpub), 2).address, 'key origins do not change the address');

  const xpub = keys[0].xpub;
  const raw = b58c.decode(xpub);
  const reversion = (version) => { const r = raw.slice(); new DataView(r.buffer).setUint32(0, version, false); return b58c.encode(r); };
  const master = HDKey.fromMasterSeed(seeds[0]);
  const code = (c) => (e) => e && e.code === c;
  throws(() => multisigAddress([master.derive("m/48'/0'/0'/2'").privateExtendedKey, keys[1].xpub], 1), 'an xprv is refused', code('PRIVATE'));
  throws(() => normalizeXpub(reversion(0x043587cf)), 'a tpub is refused', code('TESTNET'));
  throws(() => normalizeXpub(reversion(0x04b24746)), 'a zpub is refused', code('SCRIPT_TYPE'));
  throws(() => normalizeXpub(reversion(0x049d7cb2)), 'a ypub is refused', code('SCRIPT_TYPE'));
  throws(() => normalizeXpub(xpub.slice(0, -1) + (xpub.endsWith('a') ? 'b' : 'a')), 'a mistyped xpub is refused', code('INVALID'));
  throws(() => normalizeXpub('hello'), 'garbage is refused', code('INVALID'));
  throws(() => multisigAddress([xpub, xpub], 1), 'the same key twice is refused', code('DUPLICATE'));
  throws(() => multisigAddress([xpub, reversion(0x02aa7ed3)], 1), 'the same key as xpub and Zpub is refused', code('DUPLICATE'));
  const disguise = (offset, mask) => { const r = raw.slice(); r[offset] ^= mask; return b58c.encode(r); };
  throws(() => multisigAddress([xpub, disguise(12, 1), keys[1].xpub], 2), 'the same key with another child number is refused', code('DUPLICATE'));
  throws(() => multisigAddress([xpub, disguise(5, 0xff), keys[1].xpub], 2), 'the same key with another parent fingerprint is refused', code('DUPLICATE'));
  throws(() => multisigAddress([xpub, disguise(4, 1), keys[1].xpub], 2), 'the same key with another depth is refused', code('DUPLICATE'));
  throws(() => multisigAddress([xpub], 1), 'a single key is refused', code('TOO_FEW'));
  throws(() => multisigAddress(keys.map((k) => k.xpub), 4), 'a threshold above the keys is refused', code('THRESHOLD'));
  throws(() => multisigAddress(keys.map((k) => k.xpub), 0), 'a zero threshold is refused', code('THRESHOLD'));
  const sixteen = Array.from({ length: 16 }, (_, i) => master.derive(`m/48'/0'/${i}'/2'`).publicExtendedKey);
  throws(() => multisigAddress(sixteen, 2), 'more than 15 keys are refused', code('TOO_MANY'));
  eq(multisigAddress(sixteen.slice(0, 15), 15).n, 15, '15 keys are accepted');
  done(`${ADDR.vaults.length} vaults, origins, 16 refusals`);
}

/* ════════════════════════════════════════════════════════════════ */
group('SLIP-39 — official vectors (passphrase "TREZOR")');
{
  let valid = 0, invalid = 0;
  for (const [desc, mnemonics, secretHex, xprv] of SLIP39) {
    if (secretHex) {
      const secret = slip39Recover(mnemonics, 'TREZOR');
      eq(toHex(secret), secretHex, desc);
      eq(HDKey.fromMasterSeed(secret).privateExtendedKey, xprv, desc + ' (xprv)');
      valid++;
    } else {
      throws(() => slip39Recover(mnemonics, 'TREZOR'), desc);
      invalid++;
    }
  }
  done(`${valid} valid, ${invalid} invalid — all as expected`);
}

group('SLIP-39 — creating sheets');
{
  check(isSlip39Passphrase('Correct Horse 42!~'), 'printable ASCII passphrase accepted');
  check(!isSlip39Passphrase('pässwörd') && !isSlip39Passphrase('tab\there') && !isSlip39Passphrase('🔑'), 'other characters refused');
  throws(() => slip39Create(new Uint8Array(16), 2, 3, 'città'), 'creation refuses a non-ASCII passphrase', (e) => e.message === 'SLIP39_PASSPHRASE');
  throws(() => slip39Recover([], 'città'), 'recovery refuses a non-ASCII passphrase', (e) => e.message === 'SLIP39_PASSPHRASE');
  const rng = seededRng('slip39');
  let slowest = 0;
  for (const [m, n] of [[2, 3], [3, 5], [4, 7], [2, 7], [6, 7]]) {
    for (const pass of ['', 'TREZOR']) {
      const secret = rng(new Uint8Array(16));
      const t0 = Date.now();
      const shares = slip39Create(secret, m, n, pass);
      slowest = Math.max(slowest, Date.now() - t0);
      eq(shares.length, n, `${m} of ${n}: ${n} sheets`);
      check(shares.every((s) => s.split(' ').length === 20), `${m} of ${n}: 20 words each`);
      check(new Set(shares.map((s) => s.split(' ').slice(0, 3).join(' '))).size === 1, `${m} of ${n}: same first words on every sheet`);
      const pick = shares.slice(n - m);
      eq(toHex(slip39Recover(pick, pass)), toHex(secret), `${m} of ${n}: the last ${m} sheets recover`);
      if (pass) check(toHex(slip39Recover(pick, 'wrong')) !== toHex(secret), `${m} of ${n}: a wrong passphrase gives another wallet`);
      throws(() => slip39Recover(shares.slice(0, m - 1), pass), `${m} of ${n}: ${m - 1} sheets are not enough`);
    }
  }
  done(`round trips (slowest creation, with its self-check: ${slowest} ms)`);
}

/* ════════════════════════════════════════════════════════════════ */
group('Shamir (AmnesicWallet format) — the field GF(2^8)');
{
  eq(GF.mul(0x53, 0xca), 0x01, '{53}·{CA} = {01}, the FIPS-197 example');
  eq(GF.mul(0x57, 0x83), 0xc1, '{57}·{83} = {C1}, the FIPS-197 example');
  let inverses = 0, commut = 0;
  for (let a = 1; a < 256; a++) {
    if (GF.mul(a, GF.div(1, a)) === 1) inverses++;
    for (let b = 1; b < 256; b += 17) if (GF.mul(a, b) === GF.mul(b, a)) commut++;
  }
  eq(inverses, 255, 'every non-zero element has an inverse');
  eq(commut, 255 * 15, 'multiplication is commutative');
  throws(() => GF.div(1, 0), 'division by zero is refused');
  done('field arithmetic');
}

group('Shamir — splitting and reassembling');
{
  const rng = seededRng('shamir');
  let checks = 0;
  for (const len of [16, 20, 24, 28, 32]) {
    for (const [m, n] of [[2, 3], [3, 5], [2, 2], [4, 7], [7, 7]]) {
      const secret = rng(new Uint8Array(len));
      const ys = shamirSplit(secret, n, m, rng);
      const parts = ys.map((y, i) => ({ x: i + 1, y }));
      for (const sub of combos(parts, m)) { eq(toHex(shamirCombine(sub)), toHex(secret), `${m} of ${n}, ${len} bytes`); checks++; }
      if (m < n) eq(toHex(shamirCombine(parts)), toHex(secret), `${m} of ${n}: all parts together`);
      for (const sub of combos(parts, m - 1)) {
        check(toHex(shamirCombine(sub)) !== toHex(secret), `${m} of ${n}: ${m - 1} parts do not give the secret`);
        checks++;
      }
      // each part is a valid BIP-39 phrase of the same length
      check(ys.every((y) => validateMnemonic(entropyToMnemonic(y, wordlist), wordlist)), 'parts are valid word lists');
    }
  }
  throws(() => shamirSplit(new Uint8Array(16), 3, 1), 'threshold 1 is refused');
  throws(() => shamirSplit(new Uint8Array(16), 2, 3), 'threshold above parts is refused');
  throws(() => shamirSplit(new Uint8Array(16), 17, 2), 'more than 16 parts is refused');
  throws(() => shamirSplit(new Uint8Array(0), 3, 2), 'an empty secret is refused');
  const p = shamirSplit(new Uint8Array(16).fill(7), 3, 2, rng).map((y, i) => ({ x: i + 1, y }));
  throws(() => shamirCombine([p[0], { x: 1, y: p[1].y }]), 'the same part number twice is refused');
  throws(() => shamirCombine([p[0], { x: 0, y: p[1].y }]), 'part number 0 is refused');
  throws(() => shamirCombine([p[0], { x: 2, y: p[1].y.slice(0, 12) }]), 'parts of different length are refused');
  done(`${checks} combinations`);
}

group('Shamir — below the threshold every secret stays equally likely');
{
  // With m-1 parts fixed, each candidate secret byte corresponds to exactly one
  // polynomial: count, over all 256 values of the free coefficient, which
  // secrets are consistent with two parts of a 3-of-5 split. Perfect secrecy
  // means every one of the 256 secrets appears, once.
  const rng = seededRng('secrecy');
  const secret = rng(new Uint8Array(1));
  const ys = shamirSplit(secret, 5, 3, rng);
  const known = [{ x: 2, y: ys[1] }, { x: 4, y: ys[3] }];
  const seen = new Set();
  for (let guess = 0; guess < 256; guess++) {
    // the guessed third point at x = 5 fixes the polynomial; read its value at 0
    const s = shamirCombine([...known, { x: 5, y: Uint8Array.of(guess) }]);
    seen.add(s[0]);
  }
  eq(seen.size, 256, 'two parts leave all 256 values of each byte possible');
  done('perfect secrecy');
}

group('Shamir — parts made by earlier versions still reassemble');
{
  let n = 0;
  for (const c of COMPAT.cases) {
    const parts = c.shares.map((s) => ({ x: s.x, y: hex(s.y) }));
    for (const sub of combos(parts, COMPAT.threshold)) { eq(toHex(shamirCombine(sub)), c.secret, `version 1.0.1 parts, ${c.secret.length / 2} bytes`); n++; }
    eq(verificationCode(hex(c.secret)), c.code, 'verification code unchanged');
  }
  eq(verificationCode(new Uint8Array(16)), toHex(sha256(new Uint8Array(16)).slice(0, 2)).toUpperCase(), 'code = first 2 bytes of SHA-256');
  done(`${COMPAT.cases.length} backups, ${n} combinations`);
}

group('Sequential split');
{
  const words = 'a b c d e f g h i j k l m n o'.split(' ');
  const parts = classicSplit(words, 4);
  eq(parts.map((p) => p.words.length).join(','), '4,4,4,3', '15 words in 4 parts');
  eq(parts.flatMap((p) => p.words).join(' '), words.join(' '), 'the parts, in order, give back the words');
  eq(parts.map((p) => `${p.from}-${p.to}`).join(' '), '1-4 5-8 9-12 13-15', 'word ranges');
  done('groups');
}

/* ════════════════════════════════════════════════════════════════ */
group('Entropy — combination of the sources');
{
  const csprng = seededRng('csprng')(new Uint8Array(64));
  const mouse = sha256(new TextEncoder().encode('mouse'));
  const dice = sha256(new TextEncoder().encode('dice'));
  const keys = sha256(new TextEncoder().encode('keys'));
  const domain = new TextEncoder().encode('AmnesicWallet/entropy/v1');
  const expected = (parts) => {
    const all = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
    let o = 0; for (const p of parts) { all.set(p, o); o += p.length; }
    return sha256(all);
  };
  const M = Uint8Array.of(1), D = Uint8Array.of(2), K = Uint8Array.of(3);
  for (const nBytes of [16, 20, 24, 28, 32]) {
    const out = combineEntropy(nBytes, { mouse, dice, keys }, csprng.slice());
    eq(out.length, nBytes, `${nBytes} bytes requested, ${nBytes} returned`);
    eq(toHex(out), toHex(expected([domain, csprng, M, mouse, D, dice, K, keys]).slice(0, nBytes)), `formula, ${nBytes} bytes`);
  }
  eq(toHex(combineEntropy(16, { mouse, keys }, csprng.slice())), toHex(expected([domain, csprng, M, mouse, K, keys]).slice(0, 16)), 'without dice');
  eq(toHex(combineEntropy(16, {}, csprng.slice())), toHex(expected([domain, csprng]).slice(0, 16)), 'CSPRNG alone');
  check(toHex(combineEntropy(16, { mouse, keys: dice }, csprng.slice())) !== toHex(combineEntropy(16, { mouse, dice }, csprng.slice())),
    'the same bytes as a different source give a different result (labelled inputs)');
  const base = toHex(combineEntropy(16, { mouse, dice, keys }, csprng.slice()));
  const flip = (b) => { const c = b.slice(); c[31] ^= 1; return c; };
  check(toHex(combineEntropy(16, { mouse: flip(mouse), dice, keys }, csprng.slice())) !== base, 'one bit of the pointer changes the result');
  check(toHex(combineEntropy(16, { mouse, dice: flip(dice), keys }, csprng.slice())) !== base, 'one bit of the dice changes the result');
  check(toHex(combineEntropy(16, { mouse, dice, keys: flip(keys) }, csprng.slice())) !== base, 'one bit of the keyboard changes the result');
  const c2 = csprng.slice(); c2[0] ^= 1;
  check(toHex(combineEntropy(16, { mouse, dice, keys }, c2)) !== base, 'one bit of the CSPRNG changes the result');
  check(toHex(combineEntropy(16, { mouse, dice, keys })) !== toHex(combineEntropy(16, { mouse, dice, keys })), 'two real draws differ');
  const given = csprng.slice();
  combineEntropy(16, {}, given);
  check(given.some((b) => b !== 0), 'the caller\'s buffer is not consumed');
  for (const bad of [0, 8, 15, 17, 33, 64, 16.5, '16']) throws(() => combineEntropy(bad, {}), `length ${JSON.stringify(bad)} refused`);
  throws(() => combineEntropy(16, { mouse: new Uint8Array(31) }), 'a source that is not a 32-byte digest is refused');
  throws(() => combineEntropy(16, { dice: [1, 2, 3] }), 'a source that is not bytes is refused');
  throws(() => combineEntropy(16, {}, new Uint8Array(64)), 'a CSPRNG returning zeros stops generation', (e) => e.message === 'RNG_ANOMALY:constant');
  throws(() => combineEntropy(16, {}, Uint8Array.from({ length: 64 }, (_, i) => (i % 2 ? 0xff : 0xfe))), 'a CSPRNG returning mostly ones stops generation', (e) => e.message === 'RNG_ANOMALY:unbalanced');
  check(statisticalChecks(seededRng('ok')(new Uint8Array(64))).ok, 'a normal draw passes the checks');
  done('formula, sources, refusals');
}

group('Entropy — pointer and keyboard collectors (simulated clock)');
{
  let t = 0;
  const now = () => t;
  const mc = createMouseCollector(now);
  mc.start();
  check(mc.progress() === 0, 'no movement, no progress');
  for (let i = 0; i < 99; i++) { t += 90; mc.feed((i % 10) * 30, (i % 7) * 25); }
  check(mc.progress() < 1, '99 events are not enough');
  t += 90; mc.feed(500, 500);
  eq(mc.progress(), 1, '100 varied events over 9 s: complete');
  { let t2 = 0; const quick = createMouseCollector(() => t2); quick.start();
    for (let i = 0; i < 200; i++) { t2 += 20; quick.feed((i % 10) * 30, (i % 7) * 25); }
    check(quick.progress() < 1, 'many events in only 4 s are not enough'); }
  const d1 = mc.bytes();
  eq(d1.length, 32, 'pointer digest is 32 bytes');
  eq(mc.progress(), 0, 'samples are cleared after use');
  mc.start(); t = 0; for (let i = 0; i < 100; i++) { t += 50; mc.feed((i % 10) * 30, (i % 7) * 25 + 1); }
  check(toHex(mc.bytes()) !== toHex(d1), 'a different path gives a different digest');

  t = 0;
  const tc = createTypingCollector(now);
  tc.start();
  for (let i = 0; i < 19; i++) { t += 300; tc.feed('k' + (i % 12)); }
  check(tc.progress() < 1, '19 keys are not enough');
  t += 300; tc.feed('x');
  eq(tc.progress(), 1, '20 keys, 6 s, 13 distinct: complete');
  eq(tc.count(), 20, 'count');
  const k1 = tc.bytes();
  eq(k1.length, 32, 'keyboard digest is 32 bytes');
  eq(tc.count(), 0, 'keystrokes are cleared after use');
  tc.start(); t = 0; for (let i = 0; i < 20; i++) { t += 301; tc.feed('k' + (i % 12)); }
  check(toHex(tc.bytes()) !== toHex(k1), 'a different rhythm gives a different digest');
  done('collectors');
}

group('Entropy — dice');
{
  eq(diceRollsNeeded(128, false), 50, '128 bits need 50 rolls of one die');
  eq(diceRollsNeeded(256, false), 100, '256 bits need 100 rolls');
  eq(diceRollsNeeded(128, true), 30, 'with two identical dice, 30 double rolls');
  eq(diceRollsNeeded(256, true), 59, 'with two identical dice, 59 double rolls for 256 bits');
  check(50 * Math.log2(6) >= 128 && 100 * Math.log2(6) >= 256, 'single-die counts cover the entropy');
  check(30 * Math.log2(21) >= 128 && 59 * Math.log2(21) >= 256, 'double-roll counts cover it even if pairs are entered sorted');
  eq(toHex(diceBytesFrom([1, 2, 3, 4, 5, 6])), toHex(sha256(Uint8Array.of(1, 2, 3, 4, 5, 6))), 'dice digest');
  for (const bad of [[0], [7], [1.5], ['3']]) throws(() => diceBytesFrom(bad), `die value ${JSON.stringify(bad[0])} refused`);
  done('dice');
}

/* ════════════════════════════════════════════════════════════════ */
group('Powers-of-2 grid');
{
  const rows = metalRows('abandon zoo about');
  eq(rows[0].n, 1, '"abandon" is number 1');
  eq(rows[1].n, 2048, '"zoo" is number 2048');
  eq(rows[0].marks.filter(Boolean).length, 1, 'no row is ever empty');
  check(rows.every((r) => r.marks.reduce((s, on, i) => s + (on ? [2048, 1024, 512, 256, 128, 64, 32, 16, 8, 4, 2, 1][i] : 0), 0) === r.n), 'the marks add up to the number');
  throws(() => metalRows('abandon bitcoinz'), 'a word outside the dictionary is refused');
  // SLIP-39 dictionary: positions from the official wordlist.txt of
  // trezor/python-shamir-mnemonic (academic = line 1, zero = line 1024).
  const sr = metalRows('academic acid husband lunar zero', 'slip39');
  eq(sr.map((r) => r.n).join(' '), '1 2 449 544 1024', 'SLIP-39 words are numbered as in the official list');
  eq(sr[0].marks.length, 11, 'a SLIP-39 row has 11 columns, 1024 down to 1');
  check(sr.every((r) => r.marks.reduce((s, on, i) => s + (on ? [1024, 512, 256, 128, 64, 32, 16, 8, 4, 2, 1][i] : 0), 0) === r.n), 'the SLIP-39 marks add up to the number');
  throws(() => metalRows('abandon', 'slip39'), 'a BIP-39-only word is refused in a SLIP-39 grid');
  done('grid');
}

/* ════════════════════════════════════════════════════════════════ */
group('Encoding helpers');
{
  const pub = HDKey.fromMasterSeed(new Uint8Array(32).fill(1)).derive("m/84'/0'/0'/0/0").publicKey;
  check(btcAddressFromPubkey(pub, 'native').startsWith('bc1q'), 'native starts with bc1q');
  check(btcAddressFromPubkey(pub, 'taproot').startsWith('bc1p'), 'taproot starts with bc1p');
  check(btcAddressFromPubkey(pub, 'p2sh').startsWith('3'), 'p2sh starts with 3');
  check(btcAddressFromPubkey(pub, 'legacy').startsWith('1'), 'legacy starts with 1');
  eq(base58.decode(ADDR.seeds[0].trx)[0], 0x41, 'TRON version byte 0x41');
  done('prefixes');
}

/* ════════════════════════════════════════════════════════════════ */
group('Derivation paths — every known path, account and network (bip_utils / embit)');
{
  let n = 0;
  for (const v of PATHS.seeds) {
    const seed = mnemonicToSeedSync(v.mnemonic, v.passphrase);
    for (const row of v.paths) {
      if (row.chain === 'btc') {
        for (const [fmt, addr] of Object.entries(row.addresses)) { eq(addressAtPath(seed, 'btc', row.path, fmt), addr, `BTC ${fmt} at ${row.path}`); n++; }
      } else { eq(addressAtPath(seed, row.chain, row.path), row.address, `${row.chain} at ${row.path}`); n++; }
    }
    eq(addressAtPath(seed, 'sol', null), v.solSeedBytes, 'Solana with no path (first 32 bytes of the seed)'); n++;

    // deriveWith(): every derivation button of every network, for accounts 1, 2 and 5
    for (const account of [0, 1, 4]) {
      for (const chain of ['btc', 'eth', 'trx', 'sol']) {
        for (const d of DERIVATIONS[chain]) {
          if (d.group) {
            for (const e of d.group) {
              for (const fmt of ['native', 'taproot', 'p2sh', 'legacy']) {
                const r = deriveWith(seed, chain, d.id, account, { entry: e.id, fmt });
                const acct = e.account === undefined ? account : 0;
                eq(r.account, acct, `${d.id}/${e.id}: account used`);
                eq(r.entry.id, e.id, `${d.id}/${e.id}: path chosen`);
                eq(r.path, `${e.base}/${e.account === undefined ? account : e.account}'/0/0`, `${d.id}/${e.id}: path`);
                eq(r.acctPath, r.path.slice(0, -4), `${d.id}/${e.id}: account path`);
                const w = v.paths.find(x => x.chain === 'btc' && x.path === r.path);
                if (w) { eq(r.address, w.addresses[fmt], `BTC ${fmt} on ${r.path}`); n++; }
                else check(e.account !== undefined, `${r.path} has an independent value`);
              }
            }
            const first = deriveWith(seed, chain, d.id, account);
            eq(first.entry.id, d.group[0].id, `${d.id}: the first path by default`);
            eq(first.fmt, d.group[0].fmt || 'native', `${d.id}: the format of its wallets by default`);
            eq(deriveWith(seed, chain, d.id, account, { entry: 'nope', fmt: 'nope' }).entry.id, d.group[0].id, `${d.id}: an unknown path or format falls back`);
            continue;
          }
          const r = deriveWith(seed, chain, d.id, account);
          const acct = hasAccounts(d) ? account : 0;
          eq(r.account, acct, `${chain}/${d.id}: account used`);
          let want;
          if (d.path === null) want = v.solSeedBytes;
          else if (d.id === 'sollet') want = v.solSollet[String(acct)];
          else if (d.id === 'secp44') want = v.solSecp44[String(acct)];
          else {
            const w = v.paths.find(x => x.chain === chain && x.template === d.path && x.account === acct);
            check(!!w, `${chain} ${d.path} has an independent value`);
            want = w && (chain === 'btc' ? w.addresses[d.fmt] : w.address);
          }
          eq(r.address, want, `${chain}/${d.id} account ${account + 1}`); n++;
          eq(r.path, fillPath(d.path, acct), `${chain}/${d.id} path`);
          if (chain === 'btc') { eq(r.fmt, d.fmt, `btc/${d.id} format`); eq(r.acctPath, r.path.slice(0, -4), `btc/${d.id} account path`); }
        }
      }
    }
    eq(derivationChoices('eth', 0).map(x => x.label).join(' '), "m/44'/60'/0'/0/0 m/44'/60'/0'/0", 'Ethereum, account 1: two different paths');
    eq(derivationChoices('eth', 1).map(x => x.label).join(' '), "m/44'/60'/0'/0/1 m/44'/60'/1'/0/0 m/44'/60'/0'/1", 'Ethereum, account 2: three different paths');
    eq(derivationChoices('trx', 0).length, 2, 'TRON, account 1: two different paths');
    eq(derivationChoices('sol', 0).map(x => x.label).join(' '), "m/44'/501'/0'/0' m/44'/501'/0' m/44'/501'/0'/0/0 m/44'/501' No path m/501'/0'/0/0", 'Solana: every path, by its path');
    eq(derivationChoices('btc', 2).map(x => x.label).join(', '), 'Native SegWit, Taproot, Nested SegWit, Legacy, ETH / TRON paths, Other wallets', 'Bitcoin: the formats by name');
    check(!hasAccounts(DERIVATIONS.btc.find(d => d.id === 'other'), DERIVATIONS.btc.find(d => d.id === 'other').group.find(e => e.id === 'postmix')), 'a Samourai account has no other accounts');
    check(hasAccounts(DERIVATIONS.btc.find(d => d.id === 'cross')), 'the Ethereum and TRON paths have accounts');
    check(!hasAccounts(DERIVATIONS.sol.find(d => d.id === 'root')) && !hasAccounts(DERIVATIONS.sol.find(d => d.id === 'none')), 'single-address derivations have no accounts');
    throws(() => deriveWith(seed, 'eth', 'nope', 0), 'an unknown derivation is refused');

    // findAddress(): the path of an address, found from the words alone
    const find = (addr) => { const it = findAddress(seed, addr); let r; do { r = it.next(); } while (!r.done); return r.value; };
    const cases = [
      [v.change['native/1/1'][3], "m/84'/0'/1'/1/3"],
      [v.change['taproot/0/0'][4], "m/86'/0'/0'/0/4"],
      [v.change['legacy/1/0'][2], "m/44'/0'/1'/0/2"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/44'/60'/0'/0/1").addresses.native, "m/44'/60'/0'/0/1"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/44'/195'/4'/0/0").addresses.taproot, "m/44'/195'/4'/0/0"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/44'/60'/1'/1/0").addresses.p2sh, "m/44'/60'/1'/1/0"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/0'/1/4").addresses.legacy, "m/0'/1/4"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/44'/145'/1'/0/0").addresses.legacy, "m/44'/145'/1'/0/0"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/84'/0'/2147483646'/1/4").addresses.native, "m/84'/0'/2147483646'/1/4"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/84'/0'/2147483645'/0/1").addresses.native, "m/84'/0'/2147483645'/0/1"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/0'/0'/4'").addresses.native, "m/0'/0'/4'"],
      [v.paths.find(x => x.chain === 'btc' && x.path === "m/84'/0'/4'/0/0").addresses.p2sh, "m/84'/0'/4'/0/0"],
      [v.paths.find(x => x.chain === 'eth' && x.path === "m/44'/60'/4'/0/0").address, "m/44'/60'/4'/0/0"],
      [v.paths.find(x => x.chain === 'eth' && x.path === "m/44'/60'/0'/4").address.toLowerCase(), "m/44'/60'/0'/4"],
      [v.paths.find(x => x.chain === 'trx' && x.path === "m/44'/60'/0'/0/1").address, "m/44'/60'/0'/0/1"],
      [v.paths.find(x => x.chain === 'sol' && x.path === "m/44'/501'/4'").address, "m/44'/501'/4'"],
      [v.solSollet['1'], "m/501'/1'/0/0"],
      [v.solSecp44['4'], "m/44'/501'/4'/0/0"],
      [v.solSeedBytes, null],
    ];
    for (const [addr, path] of cases) { const r = find(addr); eq(r && r.path, path, `found ${addr.slice(0, 10)}…`); n++; }
    eq(find(ADDR.seeds[5].eth), null, 'an address of other words is not found');

    // The account shown by default on each network
    for (const account of [0, 1, 4]) {
      const at = (chain, tpl) => v.paths.find(r => r.chain === chain && r.account === account && r.template === tpl);
      for (const fmt of ['native', 'taproot', 'p2sh', 'legacy']) {
        const tpl = { native: "m/84'/0'/{n}'/0/0", taproot: "m/86'/0'/{n}'/0/0", p2sh: "m/49'/0'/{n}'/0/0", legacy: "m/44'/0'/{n}'/0/0" }[fmt];
        const all = deriveAll(seed, ['btc'], fmt, account);
        eq(all.btc.address, at('btc', tpl).addresses[fmt], `deriveAll BTC ${fmt}, account ${account + 1}`);
        eq(all.btc.path, at('btc', tpl).path, `deriveAll BTC path ${fmt}, account ${account + 1}`);
      }
      const all = deriveAll(seed, ['eth', 'trx', 'sol'], 'native', account);
      eq(all.eth.address, at('eth', "m/44'/60'/0'/0/{n}").address, `deriveAll ETH, account ${account + 1} (MetaMask)`);
      eq(all.trx.address, at('trx', "m/44'/195'/0'/0/{n}").address, `deriveAll TRX, account ${account + 1}`);
      eq(all.sol.address, at('sol', "m/44'/501'/{n}'/0'").address, `deriveAll SOL, account ${account + 1} (Phantom)`);
      eq(all.sol.path, `m/44'/501'/${account}'/0'`, `deriveAll SOL path, account ${account + 1}`);
      n += 9;
    }

    // Receiving and change branches
    const master = HDKey.fromMasterSeed(seed);
    for (const [key, addrs] of Object.entries(v.change)) {
      const [fmt, account, change] = key.split('/');
      const many = deriveBTCMany(master, fmt, 0, addrs.length, +change, +account);
      addrs.forEach((a, i) => { eq(many[i].address, a, `BTC ${fmt} account ${+account + 1} ${+change ? 'change' : 'receive'} #${i}`); n++; });
      eq(many[0].path, `m/${{ native: 84, taproot: 86, p2sh: 49, legacy: 44 }[fmt]}'/0'/${account}'/${change}/0`, `path of ${key}`);
    }
    // Account xpubs of the other accounts
    const acct2 = btcAccountInfo(seed, 'native', 1);
    eq(acct2.path, "m/84'/0'/1'", 'account 2 xpub path');
    check(acct2.descriptor.includes("/84h/0h/1h]"), 'account 2 descriptor carries its origin');
    eq(addressesFromXpub(acct2.xpub, 'native', 0, 0, 1)[0].address, v.change['native/1/0'][0], 'account 2 xpub gives account 2 addresses');

    // Accounts on the paths of other networks and wallets: their addresses, change and descriptors
    const onPath = (p, fmt) => v.paths.find(x => x.chain === 'btc' && x.path === p).addresses[fmt];
    for (const [acctPath, change, tplIdx] of [["m/44'/60'/0'", 0, [0, 1, 4]], ["m/44'/195'/0'", 0, [0, 1, 4]], ["m/0'", 1, [0, 1, 4]],
      ["m/84'/0'/2147483646'", 0, [0, 1, 4]], ["m/84'/0'/2147483646'", 1, [0, 1, 4]], ["m/84'/0'/2147483645'", 0, [0, 1, 4]]]) {
      for (const fmt of ['native', 'taproot', 'p2sh', 'legacy']) {
        const many = deriveBTCMany(master, fmt, 0, 5, change, 7, true, acctPath);   // the account number is ignored
        for (const i of tplIdx) { eq(many[i].address, onPath(`${acctPath}/${change}/${i}`, fmt), `BTC ${fmt} at ${acctPath}/${change}/${i}`); n++; }
        eq(many[2].path, `${acctPath}/${change}/2`, `path of the list at ${acctPath}`);
      }
    }
    for (const [acctPath, want] of Object.entries(v.groupDescriptors)) {
      for (const [fmt, desc] of Object.entries(want)) {
        const info = btcAccountInfo(seed, fmt, 9, acctPath);
        eq(info.descriptor, desc, `descriptor of ${acctPath}, ${fmt}`); n++;
        eq(info.path, acctPath, `xpub path ${acctPath}`);
        eq(addressesFromXpub(info.xpub, fmt, 0, 0, 1)[0].address, onPath(`${acctPath}/0/0`, fmt), `xpub of ${acctPath} gives its addresses`);
      }
    }
  }
  // The default account 1 is exactly what earlier versions showed
  for (const v of ADDR.seeds) {
    const seed = mnemonicToSeedSync(v.mnemonic, v.passphrase);
    const a = deriveAll(seed, ['btc', 'eth', 'trx', 'sol'], 'native');
    const b = deriveAll(seed, ['btc', 'eth', 'trx', 'sol'], 'native', 0);
    check(a.btc.address === v.btc.native[0] && a.eth.address === v.eth && a.trx.address === v.trx && a.sol.address === v.sol, 'account 1 unchanged');
    check(JSON.stringify(a) === JSON.stringify(b), 'account 1 is the default');
  }
  done(`${PATHS.seeds.length} seeds, ${n} addresses`);
}

group('Derivation paths — reading and refusing');
{
  eq(pathToStringSafe("m/44'/60'/0'/0/0"), "m/44'/60'/0'/0/0", 'apostrophes');
  eq(pathToStringSafe('m/44h/60H/0h/0/0'), "m/44'/60'/0'/0/0", 'h and H mean hardened');
  eq(pathToStringSafe(' m / 84\' / 0\' '), "m/84'/0'", 'spaces ignored');
  eq(pathToStringSafe('m'), 'm', 'the master key alone');
  for (const bad of ['', '44/0', "m/44''", 'm/-1', 'm/2147483648', "m/2147483648'", 'm//0', 'm/0/', 'm/a', 'M/0', 'm/99999999999'])
    check(parsePath(bad) === null, `refused: "${bad}"`);
  eq(parsePath("m/2147483647'")[0].index, 2147483647, 'largest index');
  const seed = mnemonicToSeedSync(PATHS.seeds[0].mnemonic, '');
  throws(() => addressAtPath(seed, 'sol', "m/44'/501'/0'/0"), 'Solana refuses a non-hardened step', e => e.message === 'SOL_HARDENED_ONLY');
  throws(() => addressAtPath(seed, 'eth', 'm/x'), 'an invalid path is refused', e => e.message === 'INVALID_PATH');
  throws(() => addressAtPath(seed, 'doge', "m/44'"), 'an unknown network is refused', e => e.message === 'INVALID_CHAIN');
  throws(() => deriveAll(seed, ['btc'], 'native', -1), 'a negative account is refused');
  throws(() => deriveAll(seed, ['btc'], 'native', 2 ** 31), 'an account beyond the hardened range is refused');
  throws(() => deriveAll(seed, ['btc'], 'native', 1.5), 'a fractional account is refused');
  for (const chain of Object.keys(DERIVATIONS)) {
    DERIVATIONS[chain].forEach(d => (d.group ? d.group.map(e => ({ path: `${e.base}/${e.account ?? 3}'/0/0` })) : [d])
      .forEach(x => check(x.path === null || parsePath(fillPath(x.path, 3)) !== null, `${chain} derivation ${x.path} is a valid path`)));
  }
  eq(JSON.stringify(addressKind('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu')), '{"chain":"btc","format":"native"}', 'kind: native');
  eq(addressKind('bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr').format, 'taproot', 'kind: taproot');
  eq(addressKind('37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf').format, 'p2sh', 'kind: p2sh');
  eq(addressKind('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA').format, 'legacy', 'kind: legacy');
  eq(addressKind('0x9858EfFD232B4033E47d90003D41EC34EcaEda94').chain, 'eth', 'kind: eth');
  eq(addressKind('TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH').chain, 'trx', 'kind: tron');
  eq(addressKind('HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk').chain, 'sol', 'kind: solana');
  for (const bad of ['', 'hello', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv', '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabB', '0x123', 'tb1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'])
    eq(addressKind(bad), null, `kind: not an address "${bad}"`);
  throws(() => findAddress(seed, 'hello').next(), 'searching a non-address is refused', e => e.message === 'UNKNOWN_ADDRESS');
  done('paths');
}
function pathToStringSafe(t) { const p = parsePath(t); return p && ('m' + p.map(x => `/${x.index}${x.hardened ? "'" : ''}`).join('')); }

group('Seed diagnosis — which word is wrong');
{
  const ok = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  let d = diagnoseMnemonic(ok);
  check(d.valid && d.countOk && d.checksumOk && d.unknown.length === 0 && d.count === 12, 'a valid seed');
  d = diagnoseMnemonic('  Abandon ' + ok.split(' ').slice(1).join('\n ').toUpperCase());
  check(d.valid, 'capitals, spaces and new lines do not matter');

  d = diagnoseMnemonic(ok.replace('about', 'abuot'));
  eq(d.unknown.length, 1, 'one unknown word');
  eq(d.unknown[0].position, 12, 'its position');
  eq(d.unknown[0].word, 'abuot', 'the word as typed');
  eq(d.unknown[0].suggestions[0], 'about', 'swapped letters: the right word first');
  check(!d.valid && !d.checksumOk, 'not valid');

  d = diagnoseMnemonic(ok.replace('abandon', 'abandn'));
  eq(d.unknown[0].position, 1, 'first word');
  eq(d.unknown[0].suggestions[0], 'abandon', 'a missing letter');
  eq(diagnoseMnemonic(ok.replace('about', 'abouts')).unknown[0].suggestions[0], 'about', 'an extra letter');
  eq(suggestWords('envel')[0], 'envelope', 'a truncated word: the four-letter prefix finds it');
  check(suggestWords('qqqqqqqq').length === 0, 'nothing close: no suggestion');
  eq(suggestWords('abse')[0], 'absent', 'four letters: the word they begin');
  check(suggestWords('xylophone').length <= 3, 'at most three suggestions');
  check(suggestWords('abuot').every(w => wordlist.includes(w)), 'suggestions are list words');

  d = diagnoseMnemonic(ok.split(' ').slice(0, 11).join(' '));
  check(!d.countOk && d.count === 11 && d.unknown.length === 0 && !d.valid, 'eleven words: the count is wrong');
  d = diagnoseMnemonic(ok.replace('about', 'abandon'));
  check(d.countOk && d.unknown.length === 0 && !d.checksumOk, 'every word exists, the checksum fails');
  d = diagnoseMnemonic('');
  check(d.count === 0 && !d.valid, 'empty');
  d = diagnoseMnemonic('abandon abandonn zooo about');
  eq(d.unknown.map(u => u.position).join(','), '2,3', 'several unknown words, each with its position');

  // Official vectors (trezor/python-mnemonic) with one word misspelt: the
  // checksum leaves the right word among the suggestions — even three
  // letters off — and every suggestion makes the seed valid.
  for (const [k, pos, typo] of [[2, 4, 'amout'], [9, 0, 'lgeal'], [15, 3, 'crd'], [17, 21, 'drvie'], [23, 7, 'heavyy'], [20, 6, 'hoel'], [12, 9, 'eldr']]) {
    const w = BIP39[k][1].split(' ');
    const right = w[pos];
    w[pos] = typo;
    const u = diagnoseMnemonic(w.join(' ')).unknown[0];
    check(u.checked && u.suggestions.includes(right), `"${typo}": the suggestions include "${right}"`);
    check(u.suggestions.every((c) => { const x = w.slice(); x[pos] = c; return validateMnemonic(x.join(' '), wordlist); }), `"${typo}": every suggestion makes the seed valid`);
  }
  {
    const w = BIP39[23][1].split(' ');          // 24 words: 8 check bits
    const right = w[5];
    w[5] = 'svrvey';                            // two letters off "survey"
    eq(diagnoseMnemonic(w.join(' ')).unknown[0].suggestions[0], right, 'a 24-word seed: the right word comes first');
  }
  {
    // Every word in the list, checksum broken: the leads include the right change
    const w = BIP39[18][1].split(' ');          // "cat swing flag ..."
    const x = w.slice(); x[0] = 'hat';          // "cat" -> "hat": one letter
    const d3 = diagnoseMnemonic(x.join(' '));
    if (!d3.valid) check(d3.fixes.some((f) => f.kind === 'word' && f.position === 1 && f.to === 'cat'), 'checksum broken by a similar word: "hat" -> "cat" is among the leads');
    const y = w.slice(); [y[4], y[5]] = [y[5], y[4]];
    const d4 = diagnoseMnemonic(y.join(' '));
    if (!d4.valid) check(d4.fixes.some((f) => f.kind === 'swap' && f.position === 5), 'two words in the wrong order: the swap is among the leads');
    check(d3.fixes.concat(d4.fixes).length <= 12, 'at most six leads each');
  }

  // Every official vector is diagnosed as valid; one changed word never is
  for (const v of BIP39) {
    check(diagnoseMnemonic(v[1]).valid, 'official vector valid');
    const w = v[1].split(' ');
    w[3] = w[3] === 'zoo' ? 'zone' : 'zoo';
    const d2 = diagnoseMnemonic(w.join(' '));
    check(d2.valid === validateMnemonic(w.join(' '), wordlist), 'diagnosis agrees with the BIP-39 check');
  }
  done('diagnosis');
}

group('Watch-only — addresses from an account xpub, ypub or zpub (embit / bip_utils)');
{
  let n = 0;
  for (const v of PATHS.xpubs) {
    const k = readPublicKey(v.key);
    eq(k.xpub, v.xpub, `${v.path}: read as a plain xpub`);
    eq(k.depth, v.depth, `${v.path}: depth`);
    const label = v.key.slice(0, 4);
    eq(k.kind, label, `${v.path}: kind`);
    eq(k.format, { xpub: null, ypub: 'p2sh', zpub: 'native' }[label], `${v.path}: suggested format`);
    for (const fmt of ['native', 'taproot', 'p2sh', 'legacy']) {
      addressesFromXpub(k.xpub, fmt, 0, 0, 3).forEach((a, i) => { eq(a.address, v.receive[fmt][i], `${v.path} ${fmt} receive #${i}`); n++; });
      addressesFromXpub(k.xpub, fmt, 1, 0, 2).forEach((a, i) => { eq(a.address, v.change[fmt][i], `${v.path} ${fmt} change #${i}`); n++; });
      eq(xpubDescriptor(k.xpub, fmt), v.descriptor[fmt], `${v.path} ${fmt} descriptor`); n++;
    }
    eq(addressesFromXpub(k.xpub, 'native', 0, 2, 1)[0].address, v.receive.native[2], 'starting from an index');
    addressesFromXpub(k.xpub, 'eth', 0, 0, 3).forEach((a, i) => { eq(a.address, v.eth[i], `${v.path} Ethereum #${i}`); n++; });
    addressesFromXpub(k.xpub, 'trx', 0, 0, 3).forEach((a, i) => { eq(a.address, v.trx[i], `${v.path} TRON #${i}`); n++; });
  }
  // What must be refused, with the reason
  const acct = HDKey.fromMasterSeed(mnemonicToSeedSync(PATHS.seeds[0].mnemonic, '')).derive("m/84'/0'/0'");
  const relabel = (b58, version) => { const r = b58c.decode(b58).slice(); new DataView(r.buffer).setUint32(0, version, false); return b58c.encode(r); };
  const code = (c) => (e) => e instanceof KeyError && e.code === c;
  throws(() => readPublicKey(acct.privateExtendedKey), 'xprv refused as private', code('PRIVATE'));
  throws(() => readPublicKey(relabel(acct.privateExtendedKey, 0x04b2430c)), 'zprv refused as private', code('PRIVATE'));
  throws(() => readPublicKey(relabel(acct.publicExtendedKey, 0x043587cf)), 'tpub refused as testnet', code('TESTNET'));
  throws(() => readPublicKey(relabel(acct.publicExtendedKey, 0x04b24746).slice(0, -1)), 'truncated key refused', code('INVALID'));
  throws(() => readPublicKey(relabel(acct.publicExtendedKey, 0x02aa7ed3)), 'Zpub (multisig) sent to the multisig check', code('MULTISIG_KEY'));
  throws(() => readPublicKey(relabel(acct.publicExtendedKey, 0x0295b43f)), 'Ypub (multisig) sent to the multisig check', code('MULTISIG_KEY'));
  throws(() => readPublicKey('hello'), 'text refused', code('INVALID'));
  throws(() => readPublicKey(''), 'empty refused', code('INVALID'));
  eq(readPublicKey('  ' + PATHS.xpubs[0].key.slice(0, 50) + '\n' + PATHS.xpubs[0].key.slice(50) + ' ').xpub, PATHS.xpubs[0].xpub, 'spaces and line breaks ignored');
  throws(() => xpubDescriptor(PATHS.xpubs[0].xpub, 'nope'), 'unknown format refused');
  done(`${PATHS.xpubs.length} keys, ${n} addresses and descriptors`);
}

/* ════════════════════════════════════════════════════════════════ */
{
  group('Electrum seeds — Electrum\'s own test values, and Python (hashlib / bip_utils)');
  let n = 0;
  for (const v of ELECTRUM.official.bip32Seeds) {
    eq(electrumSeedType(v.words), v.type, `type of “${v.words.slice(0, 24)}…”`);
    eq(toHex(electrumSeed(v.words, v.passphrase)), v.seed, `BIP-32 seed of “${v.words.slice(0, 24)}…”${v.passphrase ? ' with passphrase' : ''}`);
    n++;
  }
  for (const v of ELECTRUM.official.wallets) {
    const w = electrumWallet(v.words, v.passphrase);
    eq(w.type, v.type, `type of “${v.words.slice(0, 24)}…”`);
    eq(w.masterKey, v.masterKey, `master public key of “${v.words.slice(0, 24)}…”`);
    w.addresses(0, 0, 5).forEach((a, i) => { eq(a.address, v.receiving[i], `${v.type} receiving #${i}`); n++; });
    w.addresses(1, 0, 5).forEach((a, i) => { eq(a.address, v.change[i], `${v.type} change #${i}`); n++; });
    eq(w.addresses(0, 3, 1)[0].address, v.receiving[3], `${v.type}: starting from an index`);
  }
  for (const v of ELECTRUM.official.types) eq(electrumSeedType(v.words), v.type, `type ${v.type}`);
  for (const v of ELECTRUM.computed) {
    eq(electrumSeedType(v.words), v.type, `type of “${v.words.slice(0, 24)}…”`);
    eq(validateMnemonic(v.words, wordlist), v.type === '' || !!v.alsoBip39, `BIP-39 validity of “${v.words.slice(0, 24)}…”`);
    if (!v.type) continue;
    const w = electrumWallet(v.words, v.passphrase);
    w.addresses(0, 0, 5).forEach((a, i) => { eq(a.address, v.receiving[i], `${v.type} receiving #${i}`); n++; });
    w.addresses(1, 0, 5).forEach((a, i) => { eq(a.address, v.change[i], `${v.type} change #${i}`); n++; });
  }
  // Paths and descriptors
  const seg = electrumWallet(ELECTRUM.official.wallets[1].words, '');
  eq(seg.addresses(1, 2, 1)[0].path, "m/0'/1/2", 'Segwit path');
  check(/^wpkh\(\[[0-9a-f]{8}\/0h\]xpub[1-9A-HJ-NP-Za-km-z]+\/0\/\*\)#[a-z0-9]{8}$/.test(seg.descriptor), 'Segwit descriptor');
  const std = electrumWallet(ELECTRUM.official.wallets[0].words, '');
  eq(std.addresses(0, 0, 1)[0].path, 'm/0/0', 'Standard path');
  check(/^pkh\(\[[0-9a-f]{8}\]xpub[1-9A-HJ-NP-Za-km-z]+\/0\/\*\)#[a-z0-9]{8}$/.test(std.descriptor), 'Standard descriptor');
  // Typing: capitals, extra spaces, accents and line breaks change nothing
  const v0 = ELECTRUM.official.wallets[1];
  eq(electrumWallet('  ' + v0.words.toUpperCase().replace(/ /g, '  \n') + ' ', '').addresses(0, 0, 1)[0].address, v0.receiving[0], 'capitals and spaces ignored');
  eq(electrumNormalize('Peatón  Vehículo'), 'peaton vehiculo', 'accents removed');
  eq(electrumNormalize('眼 悲 叛'), '眼悲叛', 'no space between CJK characters');
  // Finding an address
  const hit = findElectrumAddress(seg, v0.change[4]);
  check(hit && hit.change === 1 && hit.index === 4 && hit.path === "m/0'/1/4", 'finds a change address');
  check(findElectrumAddress(seg, v0.receiving[0]).index === 0, 'finds the first receiving address');
  eq(findElectrumAddress(seg, ELECTRUM.official.wallets[0].receiving[0]), null, 'another wallet\'s address is not found');
  // What is refused
  throws(() => electrumWallet('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'), 'BIP-39 words are not an Electrum seed');
  throws(() => electrumWallet(ELECTRUM.official.wallets[3].words, 'x'), 'an Electrum 1.x seed has no passphrase', (e) => e.message === 'OLD_NO_PASSPHRASE');
  eq(electrumWallet(ELECTRUM.official.types[3].words).computed, false, '2FA seeds are recognised, not computed');
  eq(electrumSeedType(''), '', 'empty text is no seed');
  done(`${ELECTRUM.official.bip32Seeds.length + ELECTRUM.official.wallets.length + ELECTRUM.official.types.length + ELECTRUM.computed.length} seeds, ${n} values`);
}


/* ════════════════════════════════════════════════════════════════ */
group('Private keys — beside each address of the check');
{
  let n = 0;
  // WIF → [32-byte key, compressed?]
  const fromWIF = (w) => {
    const raw = b58c.decode(w);
    check(raw[0] === 0x80, `WIF version byte of ${w.slice(0, 6)}…`);
    if (raw.length === 34) { check(raw[33] === 0x01, 'compression flag'); return [raw.slice(1, 33), true]; }
    check(raw.length === 33, 'WIF length');
    return [raw.slice(1, 33), false];
  };
  // The address a private key gives, on each network, computed here from scratch.
  const addrFrom = (chain, text, fmt) => {
    if (chain === 'btc') { const [k] = fromWIF(text); return btcAddressFromPubkey(secp256k1.getPublicKey(k, true), fmt); }
    if (chain === 'eth' || chain === 'trx') {
      check(chain === 'eth' ? /^0x[0-9a-f]{64}$/.test(text) : /^[0-9a-f]{64}$/.test(text), `${chain} key format`);
      return { pub: secp256k1.getPublicKey(hex(text.replace(/^0x/, '')), true) };
    }
    const full = base58.decode(text);
    eq(full.length, 64, 'Solana secret key: 64 bytes');
    eq(toHex(ed25519.getPublicKey(full.slice(0, 32))), toHex(full.slice(32)), 'Solana secret key: second half is the public key');
    return base58.encode(full.slice(32));
  };

  // Published examples: BIP-84 and BIP-86, first receiving address of "abandon … about"
  const about = mnemonicToSeedSync('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about');
  eq(deriveWith(about, 'btc', 'native', 0).privateKey, 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d', 'BIP-84 m/84\'/0\'/0\'/0/0');
  eq(deriveWith(about, 'btc', 'taproot', 0).privateKey, 'KyRv5iFPHG7iB5E4CqvMzH3WFJVhbfYK4VY7XAedd9Ys69mEsPLQ', 'BIP-86 m/86\'/0\'/0\'/0/0');
  eq(deriveBTCMany(HDKey.fromMasterSeed(about), 'native', 1, 1, 0, 0, true)[0].privateKey, 'Kxpf5b8p3qX56DKEe5NqWbNUP9MnqoRFzZwHRtsFqhzuvUJsYZCy', 'BIP-84 m/84\'/0\'/0\'/0/1');
  eq(deriveBTCMany(HDKey.fromMasterSeed(about), 'native', 0, 1)[0].privateKey, undefined, 'without withKeys, no private key');
  eq(toWIF(hex('0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d'), false), '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ', 'uncompressed WIF (Bitcoin wiki example)');
  throws(() => toWIF(new Uint8Array(31)), 'a key that is not 32 bytes is refused');

  // Every derivation button of every network: the private key gives back the address
  for (const v of PATHS.seeds) {
    const seed = mnemonicToSeedSync(v.mnemonic, v.passphrase);
    for (const account of [0, 3]) {
      for (const chain of ['btc', 'eth', 'trx', 'sol']) {
        for (const d of DERIVATIONS[chain]) {
          if (d.group) {
            for (const e of d.group) for (const fmt of ['native', 'taproot', 'p2sh', 'legacy']) {
              const r = deriveWith(seed, chain, d.id, account, { entry: e.id, fmt });
              eq(addrFrom('btc', r.privateKey, fmt), r.address, `${d.id} ${r.path} ${fmt}`); n++;
              for (const a of deriveBTCMany(HDKey.fromMasterSeed(seed), fmt, 0, 3, 1, 0, true, r.acctPath)) { eq(addrFrom('btc', a.privateKey, fmt), a.address, `${fmt} ${a.path}`); n++; }
            }
            continue;
          }
          const r = deriveWith(seed, chain, d.id, account);
          if (chain === 'btc') eq(addrFrom('btc', r.privateKey, d.fmt), r.address, `btc/${d.id}`);
          else if (chain === 'sol') eq(addrFrom('sol', r.privateKey), r.address, `sol/${d.id}`);
          else {
            const { pub } = addrFrom(chain, r.privateKey);
            const back = privateKeyText(chain, hex(r.privateKey.replace(/^0x/, '')));
            eq(back, r.privateKey, `${chain}/${d.id} key text round trip`);
            const ethOf = (p) => '0x' + toHex(keccak(secp256k1.Point.fromBytes(p).toBytes(false).slice(1)).slice(-20));
            const got = chain === 'eth' ? toChecksumAddress(ethOf(pub)) : b58c.encode(Uint8Array.from([0x41, ...hex(ethOf(pub).slice(2))]));
            eq(got, r.address, `${chain}/${d.id}`);
          }
          n++;
        }
      }
    }
    // More addresses, receiving and change
    const master = HDKey.fromMasterSeed(seed);
    for (const fmt of ['native', 'taproot', 'p2sh', 'legacy']) {
      for (const a of deriveBTCMany(master, fmt, 0, 5, 1, 1, true)) { eq(addrFrom('btc', a.privateKey, fmt), a.address, `${fmt} ${a.path}`); n++; }
    }
  }

  // Electrum: standard, Segwit (p2wpkh: prefix, as Electrum exports it) and 1.x (uncompressed)
  for (const v of ELECTRUM.official.wallets) {
    const w = electrumWallet(v.words, v.passphrase || '');
    for (const change of [0, 1]) {
      for (const a of w.addresses(change, 0, 3, true)) {
        let text = a.privateKey;
        if (w.type === 'segwit') { check(text.startsWith('p2wpkh:'), 'Segwit key has the p2wpkh: prefix'); text = text.slice(7); }
        const [k, compressed] = fromWIF(text);
        eq(compressed, w.type !== 'old', `${w.type}: compressed key`);
        const pub = secp256k1.getPublicKey(k, compressed);
        const got = compressed ? btcAddressFromPubkey(pub, w.format) : b58c.encode(Uint8Array.from([0x00, ...ripemd(sha256(pub))]));
        eq(got, a.address, `Electrum ${w.type} ${a.path}`); n++;
      }
    }
    eq(w.addresses(0, 0, 1)[0].privateKey, undefined, `Electrum ${w.type}: no key without withKeys`);
  }
  done(`${n} private keys`);
}

/* ════════════════════════════════════════════════════════════════ */
console.log(`\n${passed} checks passed, ${failed} failed.`);
if (failed) {
  if (failures.length > 40) console.log(`(${failures.length - 40} more failures not shown)`);
  process.exit(1);
}
