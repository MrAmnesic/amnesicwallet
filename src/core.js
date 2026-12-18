/*
 * AmnesicWallet — offline BIP-39 wallet generator
 * Copyright (C) 2026 MrAmnesic
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation, either version 3 of the License, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program. If not, see <https://www.gnu.org/licenses/>.
 */

/* ════════════════════════════════════════════════════════════════
   CORE — every piece of cryptography and key handling lives here.

   Nothing in this file touches the page: no DOM, no timers, no
   storage, no network. That separation is deliberate. It means the
   exact code that runs in the browser is also the code exercised by
   `npm test`, against official test vectors, in CI.

   Every primitive comes from the @noble / @scure libraries, which
   are small, dependency-free and have been independently audited.
   ════════════════════════════════════════════════════════════════ */

import { entropyToMnemonic, mnemonicToEntropy, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { hmac } from '@noble/hashes/hmac.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, bech32, bech32m, createBase58check } from '@scure/base';
import slip39lib from 'slip39';
import slip39helper from 'slip39/src/slip39_helper.js';
import { ELECTRUM_OLD_WORDS } from './electrum-old-words.js';

export { entropyToMnemonic, mnemonicToEntropy, mnemonicToSeedSync, validateMnemonic, wordlist, HDKey };

const base58check = createBase58check(sha256);

export const WORD_OPTIONS = [12, 15, 18, 21, 24];
export const ENT_BYTES = { 12: 16, 15: 20, 18: 24, 21: 28, 24: 32 };

export function toHex(u) {
  return Array.from(u, b => b.toString(16).padStart(2, '0')).join('');
}

/* Words as typed by a person: trimmed, lower-case, single spaces. */
export function normalizeWords(s) {
  return String(s || '').trim().toLowerCase().replace(/\s+/g, ' ');
}

/* ════════════════════════════════════════════════════════════════
   ENTROPY
   ════════════════════════════════════════════════════════════════ */

export function isSecureRandomAvailable() {
  try {
    if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') return false;
    const probe = new Uint8Array(32);
    crypto.getRandomValues(probe);
    return probe.some(b => b !== 0);
  } catch (_) { return false; }
}

/* Three safety nets. They do not prove anything about cryptographic
   quality — nothing can, from a few bytes — but they stop generation
   if the generator has catastrophically failed (a constant, a repeated
   draw, a heavily unbalanced output). */
export function statisticalChecks(bytes) {
  const first = bytes[0];
  if (bytes.every(b => b === first)) return { ok: false, reason: 'constant' };

  const a = new Uint8Array(32), b = new Uint8Array(32);
  crypto.getRandomValues(a);
  crypto.getRandomValues(b);
  if (a.every((v, i) => v === b[i])) return { ok: false, reason: 'duplicate' };

  let ones = 0;
  for (const byte of bytes) { let v = byte; while (v) { ones += v & 1; v >>= 1; } }
  const ratio = ones / (bytes.length * 8);
  if (ratio < 0.25 || ratio > 0.75) return { ok: false, reason: 'unbalanced' };
  return { ok: true };
}

/* Domain separation: the digest can never be confused with a digest
   computed for any other purpose, by this or any other program. */
const ENTROPY_DOMAIN = new TextEncoder().encode('AmnesicWallet/entropy/v1');

/* Entropy combination. Non-negotiable rule:
   the operating system's CSPRNG (crypto.getRandomValues) is ALWAYS
   present and unconditional. The other sources are ADDED to it, they
   never replace it:

     entropy = SHA-256( domain || csprng[64]
                        || 0x01 || mouse[32] || 0x02 || dice[32] || 0x03 || keys[32] )[0..n]

   Every user source enters as a one-byte label followed by a fixed-length
   SHA-256 digest (an absent source is left out, label included), so the
   input is unambiguous: no two different sets of sources can produce it. With SHA-256 modelled as a random
   oracle, the result is unpredictable to anyone who cannot predict ALL
   the inputs: a broken or observed user source cannot weaken it, and
   a faulty CSPRNG is still covered by the dice, keyboard and pointer.

   `csprng` is a parameter only so that tests can make the output
   deterministic; the application never passes it. */
export function combineEntropy(nBytes, sources = {}, csprng = null) {
  if (!Number.isInteger(nBytes) || nBytes < 16 || nBytes > 32 || nBytes % 4) {
    throw new Error('invalid entropy length: ' + nBytes);
  }
  const base = new Uint8Array(64);
  if (csprng) base.set(csprng.subarray(0, 64));
  else crypto.getRandomValues(base);

  const chk = statisticalChecks(base);
  if (!chk.ok) throw new Error('RNG_ANOMALY:' + chk.reason);

  const parts = [ENTROPY_DOMAIN, base];
  for (const [label, key] of [[1, 'mouse'], [2, 'dice'], [3, 'keys']]) {
    const src = sources[key];
    if (src == null) continue;
    if (!(src instanceof Uint8Array) || src.length !== 32) throw new Error('invalid entropy source: ' + key);
    parts.push(Uint8Array.of(label), src);
  }
  let total = 0; for (const p of parts) total += p.length;
  const concat = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { concat.set(p, off); off += p.length; }

  const out = sha256(concat).slice(0, nBytes);
  concat.fill(0); base.fill(0);                   // best effort: JS cannot guarantee erasure
  // No statistical check on `out`: a SHA-256 digest looks random even when
  // its input is not, so such a test could only raise false alarms. The
  // checks that matter run above, on the raw generator output.
  return out;
}

/* Pointer (mouse / finger) entropy.
   Criteria, all reachable with ordinary movement: at least 8 seconds,
   100 events, 1000 px travelled and 8 changes of direction. */
export function createMouseCollector(now = () => performance.now()) {
  const samples = [];
  let startT = 0, dist = 0, turns = 0, lastDx = 0, lastDy = 0;
  return {
    start() { samples.length = 0; startT = now(); dist = 0; turns = 0; lastDx = 0; lastDy = 0; },
    feed(x, y) {
      const t = now();
      const prev = samples[samples.length - 1];
      if (prev) {
        const dx = x - prev.x, dy = y - prev.y;
        dist += Math.hypot(dx, dy);
        if ((dx !== 0 && lastDx !== 0 && Math.sign(dx) !== Math.sign(lastDx)) ||
            (dy !== 0 && lastDy !== 0 && Math.sign(dy) !== Math.sign(lastDy))) turns++;
        if (dx !== 0) lastDx = dx;
        if (dy !== 0) lastDy = dy;
      }
      samples.push({ x, y, t });
    },
    progress() {
      if (!samples.length) return 0;
      const elapsed = (now() - startT) / 1000;
      return Math.min(Math.min(elapsed / 8, 1), Math.min(samples.length / 100, 1),
                      Math.min(dist / 1000, 1), Math.min(turns / 8, 1));
    },
    bytes() {
      const buf = new Float64Array(samples.length * 3);
      samples.forEach((s, i) => { buf[i * 3] = s.x; buf[i * 3 + 1] = s.y; buf[i * 3 + 2] = s.t; });
      const h = sha256(new Uint8Array(buf.buffer));
      buf.fill(0); samples.length = 0;
      return h;
    },
  };
}

/* Keyboard entropy. The unpredictable part is not the characters
   (people choose them badly) but the timing between keystrokes.
   Requires 20 keystrokes, 5 seconds and 10 distinct keys. */
export function createTypingCollector(now = () => performance.now()) {
  const events = [];
  const seen = new Set();
  let startT = 0;
  return {
    start() { events.length = 0; seen.clear(); startT = now(); },
    feed(key) { events.push({ k: key, t: now() }); seen.add(key); },
    progress() {
      if (!events.length) return 0;
      const elapsed = (now() - startT) / 1000;
      return Math.min(Math.min(events.length / 20, 1), Math.min(elapsed / 5, 1), Math.min(seen.size / 10, 1));
    },
    count() { return events.length; },
    bytes() {
      const parts = events.map(e => e.k + ':' + e.t.toFixed(3));
      const h = sha256(new TextEncoder().encode(parts.join('|')));
      events.length = 0; seen.clear();
      return h;
    },
  };
}

/* Dice: log2(6) ≈ 2.585 bits per roll, so 128 bits need 50 rolls and
   256 bits need 100. With two dice thrown together, identical dice cannot
   be told apart and people tend to enter the smaller number first: a pair
   is then worth only log2(21) ≈ 4.39 bits (21 unordered outcomes), not
   2 × 2.585. The count assumes the worst case: 30 double rolls for 128
   bits, 59 for 256. */
export function diceRollsNeeded(entropyBits, twoDice) {
  return Math.ceil(entropyBits / Math.log2(twoDice ? 21 : 6));
}
export function diceBytesFrom(rolls) {
  if (!rolls.every(r => Number.isInteger(r) && r >= 1 && r <= 6)) throw new Error('invalid die value');
  return sha256(Uint8Array.from(rolls));
}

/* ════════════════════════════════════════════════════════════════
   SHAMIR GF(2^8) — applied directly to the BIP-39 entropy.
   Not SLIP-39 (which cannot represent an existing BIP-39 seed). Each
   part is itself encoded as a BIP-39 mnemonic of the same length, plus
   its part number (the x coordinate) and a 4-character verification
   code. The format is frozen: parts made by any earlier version must
   always reassemble (see tests/vectors/shamir-compat.json).
   ════════════════════════════════════════════════════════════════ */
export const GF = (() => {
  const exp = new Uint8Array(512), log = new Uint8Array(256);
  // Generator 0x03 with the AES polynomial 0x11b. (0x02 does NOT
  // generate the whole multiplicative group of this field; 0x03 does.)
  let x = 1;
  for (let i = 0; i < 255; i++) {
    exp[i] = x; log[x] = i;
    const xt = ((x << 1) ^ ((x & 0x80) ? 0x11b : 0)) & 0xff;   // x·2
    x = x ^ xt;                                                  // x·3
  }
  for (let i = 255; i < 512; i++) exp[i] = exp[i - 255];
  const mul = (a, b) => (a === 0 || b === 0) ? 0 : exp[log[a] + log[b]];
  const div = (a, b) => {
    if (b === 0) throw new Error('division by zero in GF(256)');
    return a === 0 ? 0 : exp[(log[a] - log[b] + 255) % 255];
  };
  return { mul, div };
})();

/* Split `secret` into n parts, any m of which reconstruct it.
   Every coefficient is drawn from the CSPRNG, independently for each
   byte. Uniform coefficients (zero included) are what the proof of
   Shamir's scheme requires: with fewer than m parts, every possible
   secret remains exactly equally likely. */
export function shamirSplit(secret, n, m, rng = (buf) => crypto.getRandomValues(buf)) {
  if (!(secret instanceof Uint8Array) || !secret.length) throw new Error('invalid secret');
  if (!Number.isInteger(n) || !Number.isInteger(m) || m < 2 || n < m || n > 16) throw new Error('invalid parameters');
  const shares = Array.from({ length: n }, () => new Uint8Array(secret.length));
  const coeffs = new Uint8Array(m);
  for (let byteI = 0; byteI < secret.length; byteI++) {
    coeffs[0] = secret[byteI];
    rng(coeffs.subarray(1));
    for (let xi = 1; xi <= n; xi++) {
      let y = 0, xp = 1;
      for (let c = 0; c < m; c++) { y ^= GF.mul(coeffs[c], xp); xp = GF.mul(xp, xi); }
      shares[xi - 1][byteI] = y;
    }
  }
  coeffs.fill(0);
  return shares;                      // shares[i] has x coordinate i + 1
}

/* Lagrange interpolation at x = 0. With at least m correct parts the
   result is the secret; with fewer it is an unrelated value, which the
   verification code detects. */
export function shamirCombine(parts) {
  if (!Array.isArray(parts) || parts.length < 1) throw new Error('no parts');
  const len = parts[0].y.length;
  const xs = new Set();
  for (const p of parts) {
    if (!Number.isInteger(p.x) || p.x < 1 || p.x > 255) throw new Error('invalid part number');
    if (xs.has(p.x)) throw new Error('duplicate part number');
    if (p.y.length !== len) throw new Error('parts of different length');
    xs.add(p.x);
  }
  const secret = new Uint8Array(len);
  for (let byteI = 0; byteI < len; byteI++) {
    let acc = 0;
    for (let i = 0; i < parts.length; i++) {
      let num = 1, den = 1;
      for (let j = 0; j < parts.length; j++) {
        if (i === j) continue;
        num = GF.mul(num, parts[j].x);
        den = GF.mul(den, parts[i].x ^ parts[j].x);
      }
      acc ^= GF.mul(parts[i].y[byteI], GF.div(num, den));
    }
    secret[byteI] = acc;
  }
  return secret;
}

/* 16 bits of SHA-256 of the entropy. A wrong reconstruction passes this
   check once in 65,536 attempts. It reveals nothing usable about the
   secret: 128 bits of entropy remain 128 bits minus 16, far beyond reach. */
export function verificationCode(entropy) {
  return toHex(sha256(entropy).slice(0, 2)).toUpperCase();
}

/* Sequential split: consecutive groups of words, rebuilt by hand. */
export function classicSplit(words, n) {
  const base = Math.floor(words.length / n);
  let extra = words.length % n;
  const out = [];
  let i = 0;
  for (let p = 0; p < n; p++) {
    const size = base + (extra > 0 ? 1 : 0);
    if (extra > 0) extra--;
    out.push({ x: p + 1, from: i + 1, to: i + size, words: words.slice(i, i + size) });
    i += size;
  }
  return out;
}

/* ════════════════════════════════════════════════════════════════
   ADDRESSES
   ════════════════════════════════════════════════════════════════ */
export const CHAINS = [
  { id: 'btc', name: 'Bitcoin',  tag: 'Native SegWit' },
  { id: 'eth', name: 'Ethereum', tag: 'EVM · 0x' },
  { id: 'trx', name: 'TRON',     tag: 'TRC-20 · Base58' },
  { id: 'sol', name: 'Solana',   tag: 'Base58' },
];

export const BTC_FORMATS = {
  native:  { id: 'native',  label: 'Native SegWit',     tag: 'bc1q…', purpose: 84, std: 'BIP-84',
             desc: "Today's standard: low fees and full compatibility." },
  taproot: { id: 'taproot', label: 'Taproot',           tag: 'bc1p…', purpose: 86, std: 'BIP-86',
             desc: 'The most recent: more privacy and even lower fees.' },
  p2sh:    { id: 'p2sh',    label: 'Nested SegWit', tag: '3…',    purpose: 49, std: 'BIP-49',
             desc: 'Accepted everywhere, even by older services.' },
  legacy:  { id: 'legacy',  label: 'Legacy',            tag: '1…',    purpose: 44, std: 'BIP-44',
             desc: 'The original format from 2009. Higher fees.' },
};

function taggedHash(tag, msg) {
  const t = sha256(new TextEncoder().encode(tag));
  const b = new Uint8Array(t.length * 2 + msg.length);
  b.set(t, 0); b.set(t, t.length); b.set(msg, t.length * 2);
  return sha256(b);
}

function b58check(version, payload) {
  const p = new Uint8Array(1 + payload.length);
  p[0] = version; p.set(payload, 1);
  return base58check.encode(p);
}

const hash160 = (b) => ripemd160(sha256(b));

/* Wallet Import Format: 0x80, the 32-byte key, 0x01 for a compressed
   public key, in Base58Check. Every BIP-32 address uses the compressed key;
   only Electrum 1.x addresses use the uncompressed one. */
export function toWIF(priv, compressed = true) {
  if (!(priv instanceof Uint8Array) || priv.length !== 32) throw new Error('invalid private key');
  return b58check(0x80, compressed ? Uint8Array.from([...priv, 0x01]) : priv);
}

/* A private key written as the wallets of each network import it:
   Bitcoin WIF; Ethereum 0x + hex (MetaMask); TRON hex without 0x
   (TronLink); Solana the 64-byte secret key, private ‖ public, in Base58
   (Phantom, Solflare). */
export function privateKeyText(chain, priv) {
  if (chain === 'btc') return toWIF(priv);
  if (chain === 'eth') return '0x' + toHex(priv);
  if (chain === 'trx') return toHex(priv);
  if (chain === 'sol') {
    const full = new Uint8Array(64);
    full.set(priv, 0); full.set(ed25519.getPublicKey(priv), 32);
    const out = base58.encode(full);
    full.fill(0);
    return out;
  }
  throw new Error('INVALID_CHAIN');
}

/* BIP-341 key-path-only output key: Q = P + H_TapTweak(P)·G.
   The internal key is taken with even Y, as the standard requires. */
function taprootOutputKey(compressedPubkey) {
  const xonly = compressedPubkey.slice(1);
  const P = secp256k1.Point.fromHex('02' + toHex(xonly));
  const t = BigInt('0x' + toHex(taggedHash('TapTweak', xonly)));
  if (t >= secp256k1.Point.CURVE().n) throw new Error('taproot tweak out of range');
  const Q = P.add(secp256k1.Point.BASE.multiply(t));
  return Q.toBytes(true).slice(1);
}

export function btcAddressFromPubkey(pubkey, format) {
  if (format === 'legacy') return b58check(0x00, hash160(pubkey));
  if (format === 'p2sh') {
    const redeem = new Uint8Array(22);
    redeem[0] = 0x00; redeem[1] = 0x14; redeem.set(hash160(pubkey), 2);
    return b58check(0x05, hash160(redeem));
  }
  if (format === 'taproot') {
    return bech32m.encode('bc', [0x01, ...bech32m.toWords(taprootOutputKey(pubkey))]);
  }
  return bech32.encode('bc', [0x00, ...bech32.toWords(hash160(pubkey))]);
}

/* Account numbers start from 0 here; the interface shows them as 1, 2, 3…
   acctPath, when given, is the account's own path (for instance
   "m/44'/60'/0'", a Bitcoin wallet on Ethereum's path), in place of the
   one of the format's BIP. */
export const btcAccountPath = (format, account = 0) => `m/${BTC_FORMATS[format].purpose}'/0'/${account}'`;
export function btcPath(format, index, change = 0, account = 0, acctPath = null) {
  return `${acctPath || btcAccountPath(format, account)}/${change}/${index}`;
}

function fingerprintHex(node) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, node.fingerprint >>> 0, false);   // big-endian, on any platform
  return toHex(b);
}

export function deriveBTC(master, format, index = 0, account = 0) {
  const fmt = BTC_FORMATS[format] ? format : 'native';
  const path = btcPath(fmt, index, 0, account);
  const f = BTC_FORMATS[fmt];
  return {
    name: `Bitcoin — ${f.label}`, symbol: 'BTC',
    address: btcAddressFromPubkey(master.derive(path).publicKey, fmt),
    path, btcFormat: fmt,
  };
}

/* change = 1 gives the change addresses, where wallets send what is left
   of a payment. withKeys adds each address's private key (WIF). */
export function deriveBTCMany(master, format, from, count, change = 0, account = 0, withKeys = false, acctPath = null) {
  const out = [];
  for (let i = from; i < from + count; i++) {
    const path = btcPath(format, i, change, account, acctPath);
    const node = master.derive(path);
    const entry = { index: i, path, address: btcAddressFromPubkey(node.publicKey, format) };
    if (withKeys) entry.privateKey = toWIF(node.privateKey);
    out.push(entry);
  }
  return out;
}

/* ── Output descriptors (BIP-380) with checksum ─────────────────── */
const DESC_INPUT = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const DESC_CHECKSUM = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const DESC_GEN = [0xf5dee51989n, 0xa9fdca3312n, 0x1bab10e32dn, 0x3706b1677an, 0x644d626ffdn];

function descPolymod(symbols) {
  let chk = 1n;
  for (const value of symbols) {
    const top = chk >> 35n;
    chk = ((chk & 0x7ffffffffn) << 5n) ^ BigInt(value);
    for (let i = 0; i < 5; i++) if ((top >> BigInt(i)) & 1n) chk ^= DESC_GEN[i];
  }
  return chk;
}

export function descriptorChecksum(desc) {
  const symbols = [];
  let groups = [];
  for (const ch of desc) {
    const v = DESC_INPUT.indexOf(ch);
    if (v < 0) throw new Error('invalid character in descriptor');
    symbols.push(v & 31);
    groups.push(v >> 5);
    if (groups.length === 3) { symbols.push(groups[0] * 9 + groups[1] * 3 + groups[2]); groups = []; }
  }
  if (groups.length === 1) symbols.push(groups[0]);
  else if (groups.length === 2) symbols.push(groups[0] * 3 + groups[1]);
  const chk = descPolymod(symbols.concat([0, 0, 0, 0, 0, 0, 0, 0])) ^ 1n;
  let out = '';
  for (let i = 0; i < 8; i++) out += DESC_CHECKSUM[Number((chk >> BigInt(5 * (7 - i))) & 31n)];
  return out;
}
export const withChecksum = (desc) => `${desc}#${descriptorChecksum(desc)}`;

/* Account xpub and descriptor, for watch-only monitoring. */
export function btcAccountInfo(seed, format, account = 0, path = null) {
  const master = HDKey.fromMasterSeed(new Uint8Array(seed));
  const f = BTC_FORMATS[format] || BTC_FORMATS.native;
  const acctPath = path || btcAccountPath(f.id, account);
  const acct = master.derive(acctPath);
  const fp = fingerprintHex(master);
  const origin = acctPath.slice(1).replace(/'/g, 'h');
  const key = `[${fp}${origin}]${acct.publicExtendedKey}/0/*`;
  const body = { native: `wpkh(${key})`, taproot: `tr(${key})`, p2sh: `sh(wpkh(${key}))`, legacy: `pkh(${key})` }[f.id];
  return { xpub: acct.publicExtendedKey, path: acctPath, fingerprint: fp, descriptor: withChecksum(body), format: f };
}

/* EIP-55 mixed-case checksum. */
export function toChecksumAddress(hex40) {
  const lower = hex40.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(lower)) throw new Error('invalid address');
  const h = toHex(keccak_256(new TextEncoder().encode(lower)));
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(h[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/* Last 20 bytes of Keccak-256 of the uncompressed public key (minus 0x04). */
function evmAddressBytes(compressedPubkey) {
  const full = secp256k1.Point.fromBytes(compressedPubkey).toBytes(false);
  return keccak_256(full.slice(1)).slice(-20);
}

/* For Ethereum and TRON, "Account 2" in MetaMask, Trust Wallet, TronLink
   and most wallets is the second address of the same branch. */
export function deriveETH(master, account = 0) {
  const path = `m/44'/60'/0'/0/${account}`;
  const address = toChecksumAddress(toHex(evmAddressBytes(master.derive(path).publicKey)));
  return { name: 'Ethereum (EVM compatible)', symbol: 'ETH', address, path,
    evmChains: ['Ethereum', 'BSC', 'Polygon', 'Arbitrum', 'Avalanche', 'Optimism', 'Base'] };
}

export function deriveTRX(master, account = 0) {
  const path = `m/44'/195'/0'/0/${account}`;
  return { name: 'TRON (TRC-20)', symbol: 'TRX', address: b58check(0x41, evmAddressBytes(master.derive(path).publicKey)), path };
}

/* SLIP-10 for ed25519: hardened derivation only. */
export function slip10Ed25519(seed, path) {
  let I = hmac(sha512, new TextEncoder().encode('ed25519 seed'), new Uint8Array(seed));
  let key = I.slice(0, 32), chain = I.slice(32);
  for (const idx of path) {
    if (!Number.isInteger(idx) || idx < 0 || idx >= 0x80000000) throw new Error('invalid index');
    const d = new Uint8Array(37);
    d[0] = 0; d.set(key, 1);
    new DataView(d.buffer).setUint32(33, (idx | 0x80000000) >>> 0, false);
    I = hmac(sha512, chain, d);
    key = I.slice(0, 32); chain = I.slice(32);
  }
  return { key, chainCode: chain };
}

/* Phantom, Solflare and Backpack: "Account 2" is m/44'/501'/1'/0'. */
export function deriveSOL(seed, account = 0) {
  const { key } = slip10Ed25519(seed, [44, 501, account, 0]);
  const address = base58.encode(ed25519.getPublicKey(key));
  key.fill(0);
  return { name: 'Solana', symbol: 'SOL', address, path: `m/44'/501'/${account}'/0'` };
}

export function deriveAll(seed, selected, btcFormat, account = 0) {
  if (!Number.isInteger(account) || account < 0 || account >= 0x80000000) throw new Error('invalid account');
  const master = HDKey.fromMasterSeed(new Uint8Array(seed));
  const results = {};
  for (const id of selected) {
    let entry = null;
    if (id === 'btc') entry = deriveBTC(master, btcFormat, 0, account);
    else if (id === 'eth') entry = deriveETH(master, account);
    else if (id === 'trx') entry = deriveTRX(master, account);
    else if (id === 'sol') entry = deriveSOL(seed, account);
    if (entry) { entry.id = id; results[id] = entry; }
  }
  return results;
}

/* ════════════════════════════════════════════════════════════════
   DERIVATION PATHS — any path, on any network
   The same words give different addresses depending on the path a
   wallet follows. These functions compute the address at any path, so
   the check can show every known path, including unusual ones.
   ════════════════════════════════════════════════════════════════ */

/* "m/44'/60'/0'/0/0" (or with h / H for hardened) → [{ index, hardened }].
   Returns null when the text is not a valid path. */
export function parsePath(text) {
  const s = String(text || '').trim().replace(/\s+/g, '');
  if (!/^m(\/\d+['hH]?)*$/.test(s)) return null;
  const parts = [];
  for (const piece of s.split('/').slice(1)) {
    const hardened = /['hH]$/.test(piece);
    const digits = hardened ? piece.slice(0, -1) : piece;
    if (digits.length > 10) return null;
    const index = Number(digits);
    if (!Number.isSafeInteger(index) || index >= 0x80000000) return null;
    parts.push({ index, hardened });
  }
  return parts;
}

export const pathToString = (parts) => 'm' + parts.map(p => `/${p.index}${p.hardened ? "'" : ''}`).join('');

/* chain: 'btc' (with a format), 'eth', 'trx' or 'sol'.
   For Solana, path null means the key made directly from the first 32
   bytes of the seed, with no derivation (solana-keygen's default). */
export function addressAtPath(seed, chain, path, btcFormat = 'native') {
  if (chain === 'sol') {
    let key;
    if (path === null) key = new Uint8Array(seed).slice(0, 32);
    else {
      const parts = parsePath(path);
      if (!parts) throw new Error('INVALID_PATH');
      if (parts.some(p => !p.hardened)) throw new Error('SOL_HARDENED_ONLY');
      key = slip10Ed25519(seed, parts.map(p => p.index)).key;
    }
    const address = base58.encode(ed25519.getPublicKey(key));
    key.fill(0);
    return address;
  }
  if (!['btc', 'eth', 'trx'].includes(chain)) throw new Error('INVALID_CHAIN');
  return secpAddress(secpPubkey(HDKey.fromMasterSeed(new Uint8Array(seed)), path), chain, btcFormat);
}

function secpPubkey(master, path) {
  const parts = parsePath(path);
  if (!parts) throw new Error('INVALID_PATH');
  return master.derive(pathToString(parts)).publicKey;
}

function secpAddress(pubkey, chain, btcFormat) {
  if (chain === 'btc') return btcAddressFromPubkey(pubkey, BTC_FORMATS[btcFormat] ? btcFormat : 'native');
  if (chain === 'eth') return toChecksumAddress(toHex(evmAddressBytes(pubkey)));
  if (chain === 'trx') return b58check(0x41, evmAddressBytes(pubkey));
  throw new Error('INVALID_CHAIN');
}

/* The derivations offered for each network, as the check shows them:
   one button each. {n} is the account chosen on screen (0 = "Account 1").
   A derivation without {n} gives a single address.
   A Bitcoin derivation with a group is a button for paths that are not
   Bitcoin's own, each chosen on its own row and read as the account of a
   Bitcoin wallet: base/n'/change/i, in any of the four formats. A path with
   an account of its own (account) has no other accounts; fmt is the format
   its wallets use.
   Sources: BIP-44/49/84/86, and the wallets' own documentation (Phantom
   lists the Solana and Ethereum paths it supports). */
export const DERIVATIONS = {
  btc: [
    { id: 'native',  label: 'Native SegWit',     fmt: 'native',  path: "m/84'/0'/{n}'/0/0", used: 'BIP-84 — most wallets today' },
    { id: 'taproot', label: 'Taproot',           fmt: 'taproot', path: "m/86'/0'/{n}'/0/0", used: 'BIP-86' },
    { id: 'p2sh',    label: 'Nested SegWit', fmt: 'p2sh',    path: "m/49'/0'/{n}'/0/0", used: 'BIP-49' },
    { id: 'legacy',  label: 'Legacy',            fmt: 'legacy',  path: "m/44'/0'/{n}'/0/0", used: 'BIP-44' },
    { id: 'cross',   label: 'ETH / TRON paths',  group: [
      { id: 'eth', label: "Ethereum's path", base: "m/44'/60'",
        used: "Ethereum's path. Account 2 of MetaMask, Trust Wallet and most Ethereum wallets is address #1 of account 1 here; account 2 of Ledger Live is account 2 here" },
      { id: 'trx', label: "TRON's path",     base: "m/44'/195'",
        used: "TRON's path. Account 2 of TronLink and most TRON wallets is address #1 of account 1 here" },
    ], used: 'Bitcoin addresses made on the paths of Ethereum and TRON, where funds can end up when a wallet mixes up networks' },
    { id: 'other',   label: 'Other wallets',     group: [
      { id: 'bip32',   label: 'BRD, MultiBit HD', base: 'm', fmt: 'legacy',
        used: "The layout of BIP-32 itself, m/account'/0/i, followed by Breadwallet (BRD) and MultiBit HD instead of BIP-44. BRD's bc1q… addresses are on the same path" },
      { id: 'bch',     label: 'Bitcoin Cash path', base: "m/44'/145'", fmt: 'legacy',
        used: "Bitcoin Cash's path. A Bitcoin Cash legacy address (1…) looks the same as a Bitcoin one: bitcoin sent to it by mistake is on this path" },
      { id: 'postmix', label: 'Samourai Postmix', base: "m/84'/0'", account: 2147483646, fmt: 'native',
        used: 'The account where Samourai Wallet and Sparrow keep coins after a Whirlpool mix' },
      { id: 'premix',  label: 'Samourai Premix',  base: "m/84'/0'", account: 2147483645, fmt: 'native',
        used: 'The account where Samourai Wallet and Sparrow keep coins waiting to be mixed in Whirlpool' },
    ], used: 'Bitcoin wallets that do not follow BIP-44, 49, 84 or 86' },
  ],
  eth: [
    { id: 'std',     path: "m/44'/60'/0'/0/{n}" },
    { id: 'live',    path: "m/44'/60'/{n}'/0/0" },
    { id: 'legacy',  path: "m/44'/60'/0'/{n}" },
  ],
  trx: [
    { id: 'std',     path: "m/44'/195'/0'/0/{n}" },
    { id: 'live',    path: "m/44'/195'/{n}'/0/0" },
    { id: 'eth',     path: "m/44'/60'/0'/0/{n}", used: "Ethereum's path: the key of the Ethereum address, shown as a TRON address" },
  ],
  sol: [
    { id: 'std',     path: "m/44'/501'/{n}'/0'" },
    { id: 'ledger',  path: "m/44'/501'/{n}'" },
    { id: 'secp44',  path: "m/44'/501'/{n}'/0/0", secp: true, used: 'A Bitcoin-style (secp256k1) derivation, whose key becomes the Solana key — the path Exodus documents for Solana' },
    { id: 'root',    path: "m/44'/501'" },
    { id: 'none',    path: null, label: 'No path', used: 'No derivation: the key is the first 32 bytes of the seed' },
    { id: 'sollet',  path: "m/501'/{n}'/0/0", secp: true, used: 'A Bitcoin-style (secp256k1) derivation, whose key becomes the Solana key' },
  ],
};

export const fillPath = (tpl, account) => (tpl === null ? null : tpl.replace(/\{n\}/g, String(account)));
/* For a group, whether its path entry (by default the first) has accounts. */
export const hasAccounts = (d, entry = null) => (d.group
  ? (entry || d.group[0]).account === undefined
  : d.path !== null && d.path.includes('{n}'));

/* The derivation buttons of a network for one account. Without a name of
   their own, they are labelled with the path itself; two derivations that
   give the same path for this account (for Ethereum, m/44'/60'/0'/0/0 is
   both the first address and the first Ledger Live account) are shown once. */
export function derivationChoices(chain, account = 0) {
  const seen = new Set();
  const out = [];
  for (const d of DERIVATIONS[chain] || []) {
    const path = d.group ? null : fillPath(d.path, hasAccounts(d) ? account : 0);
    const key = d.group ? d.id : (path === null ? 'none' : path);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ id: d.id, label: d.label || path, derivation: d });
  }
  return out;
}

/* Solana keys on a path with non-hardened steps, which ed25519 (SLIP-10)
   cannot follow: BIP-32 (secp256k1) derivation, whose private key is used
   as the ed25519 secret (old Sollet; the path Exodus documents). */
function secpSolAddress(seed, path) {
  const node = HDKey.fromMasterSeed(new Uint8Array(seed)).derive(path);
  return base58.encode(ed25519.getPublicKey(node.privateKey));
}

/* The private key behind one address of deriveWith(), as 32 raw bytes. */
function privateKeyAt(seed, chain, d, path) {
  if (chain === 'sol' && !d.secp) {
    if (path === null) return new Uint8Array(seed).slice(0, 32);
    return slip10Ed25519(seed, parsePath(path).map(p => p.index)).key;
  }
  return HDKey.fromMasterSeed(new Uint8Array(seed)).derive(pathToString(parsePath(path))).privateKey;
}

/* The address shown for one derivation of one network and account: the
   first receiving address. For a Bitcoin group, opts.entry chooses its path
   (by default the first) and opts.fmt the format (by default the entry's,
   or Native SegWit). A Bitcoin result has acctPath and fmt, which give the
   account's other addresses (deriveBTCMany) and its watch-only descriptor
   (btcAccountInfo). */
export function deriveWith(seed, chain, derivationId, account = 0, opts = {}) {
  if (!Number.isInteger(account) || account < 0 || account >= 0x80000000) throw new Error('invalid account');
  const d = (DERIVATIONS[chain] || []).find(x => x.id === derivationId);
  if (!d) throw new Error('unknown derivation');
  if (d.group) {
    const entry = d.group.find(e => e.id === opts.entry) || d.group[0];
    const acct = hasAccounts(d, entry) ? account : 0;
    const fmt = BTC_FORMATS[opts.fmt] ? opts.fmt : (entry.fmt || 'native');
    const acctPath = `${entry.base}/${entry.account === undefined ? acct : entry.account}'`;
    const path = `${acctPath}/0/0`;
    const node = HDKey.fromMasterSeed(new Uint8Array(seed)).derive(path);
    return { derivation: d, entry, account: acct, fmt, acctPath, path,
      address: btcAddressFromPubkey(node.publicKey, fmt), privateKey: toWIF(node.privateKey) };
  }
  const acct = hasAccounts(d) ? account : 0;
  const path = fillPath(d.path, acct);
  let address;
  if (chain === 'sol' && d.secp) address = secpSolAddress(seed, path);
  else address = addressAtPath(seed, chain, path, d.fmt || 'native');
  const priv = privateKeyAt(seed, chain, d, path);
  const privateKey = privateKeyText(chain, priv);
  priv.fill(0);
  const out = { derivation: d, account: acct, path, address, privateKey };
  if (chain === 'btc') { out.fmt = d.fmt; out.acctPath = btcAccountPath(d.fmt, acct); }
  return out;
}

/* ════════════════════════════════════════════════════════════════
   FINDING AN ADDRESS — which path of these words gives it
   ════════════════════════════════════════════════════════════════ */

/* What kind of address it is, from its shape and checksum. */
export function addressKind(text) {
  const a = String(text || '').trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(a)) return { chain: 'eth' };
  const lower = a.toLowerCase();
  if (lower.startsWith('bc1')) {
    try {
      const dec = (lower.startsWith('bc1p') ? bech32m : bech32).decode(lower);
      if (dec.prefix === 'bc') return { chain: 'btc', format: lower.startsWith('bc1p') ? 'taproot' : 'native' };
    } catch (_) { /* not a valid address */ }
    return null;
  }
  try {
    const raw = base58check.decode(a);
    if (raw.length === 21 && raw[0] === 0x00) return { chain: 'btc', format: 'legacy' };
    if (raw.length === 21 && raw[0] === 0x05) return { chain: 'btc', format: 'p2sh' };
    if (raw.length === 21 && raw[0] === 0x41) return { chain: 'trx' };
  } catch (_) { /* not Base58Check */ }
  try { if (base58.decode(a).length === 32) return { chain: 'sol' }; } catch (_) { /* not Base58 */ }
  return null;
}

const SEARCH_ACCOUNTS = 10;     // accounts 1…10
const SEARCH_INDEXES = 50;      // addresses #0…#49, receiving and change

/* Searches the paths of the network the address belongs to: every
   derivation the check offers, accounts 1…10, and for Bitcoin the first 50
   receiving and change addresses of each account, in every branch where
   the address format can occur. A generator, so the page can show progress:
   it yields { checked, total } and returns the match or null. */
export function* findAddress(seed, text) {
  const kind = addressKind(text);
  if (!kind) throw new Error('UNKNOWN_ADDRESS');
  const target = kind.chain === 'eth' ? String(text).trim().toLowerCase() : String(text).trim();
  const same = (addr) => (kind.chain === 'eth' ? addr.toLowerCase() === target : addr === target);
  const master = kind.chain === 'sol' ? null : HDKey.fromMasterSeed(new Uint8Array(seed));
  const jobs = [];      // each: { label, run() → match | null, size }

  if (kind.chain === 'btc') {
    const fmt = kind.format;
    const purposes = [84, 86, 49, 44];
    for (let a = 0; a < SEARCH_ACCOUNTS; a++) {
      for (const p of purposes) {
        for (const change of [0, 1]) {
          jobs.push({ size: SEARCH_INDEXES, run: () => {
            const branch = master.derive(`m/${p}'/0'/${a}'/${change}`);
            for (let i = 0; i < SEARCH_INDEXES; i++) {
              if (same(btcAddressFromPubkey(branch.deriveChild(i).publicKey, fmt))) {
                return { path: `m/${p}'/0'/${a}'/${change}/${i}`, account: a, change, index: i };
              }
            }
            return null;
          } });
        }
      }
    }
    // The paths of the groups (Ethereum, TRON, other wallets), as Bitcoin accounts
    for (const d of DERIVATIONS.btc.filter(x => x.group)) {
      for (const e of d.group) {
        const accounts = e.account === undefined ? [...Array(SEARCH_ACCOUNTS).keys()] : [e.account];
        for (const a of accounts) {
          for (const change of [0, 1]) {
            jobs.push({ size: SEARCH_INDEXES, run: () => {
              const base = `${e.base}/${a}'/${change}`;
              const branch = master.derive(base);
              for (let i = 0; i < SEARCH_INDEXES; i++) {
                if (same(btcAddressFromPubkey(branch.deriveChild(i).publicKey, fmt))) {
                  return { path: `${base}/${i}`, account: e.account === undefined ? a : undefined, change, index: i, note: `${d.label}: ${e.label}` };
                }
              }
              return null;
            } });
          }
        }
      }
    }
    jobs.push({ size: SEARCH_INDEXES, run: () => {
      for (let i = 0; i < SEARCH_INDEXES; i++) {
        const path = `m/0'/0'/${i}'`;
        if (same(btcAddressFromPubkey(master.derive(path).publicKey, fmt))) return { path, index: i };
      }
      return null;
    } });
  } else if (kind.chain === 'eth' || kind.chain === 'trx') {
    const coins = kind.chain === 'eth' ? [60, 195, 0] : [195, 60, 0];
    const enc = (pk) => secpAddress(pk, kind.chain);
    for (const coin of coins) {
      jobs.push({ size: SEARCH_INDEXES * 2, run: () => {
        const branch = master.derive(`m/44'/${coin}'/0'/0`);
        for (let i = 0; i < SEARCH_INDEXES * 2; i++) if (same(enc(branch.deriveChild(i).publicKey))) return { path: `m/44'/${coin}'/0'/0/${i}`, index: i };
        return null;
      } });
      jobs.push({ size: SEARCH_INDEXES, run: () => {
        for (let a = 0; a < SEARCH_INDEXES; a++) {
          const path = `m/44'/${coin}'/${a}'/0/0`;
          if (same(enc(master.derive(path).publicKey))) return { path, account: a };
        }
        return null;
      } });
      jobs.push({ size: SEARCH_INDEXES, run: () => {
        const branch = master.derive(`m/44'/${coin}'/0'`);
        for (let i = 0; i < SEARCH_INDEXES; i++) if (same(enc(branch.deriveChild(i).publicKey))) return { path: `m/44'/${coin}'/0'/${i}`, index: i };
        return null;
      } });
    }
  } else {
    const sol = (path) => addressAtPath(seed, 'sol', path);
    jobs.push({ size: 2, run: () => {
      if (same(sol(null))) return { path: null, note: 'solana-keygen default: the first 32 bytes of the seed, no path' };
      if (same(sol("m/44'/501'"))) return { path: "m/44'/501'" };
      return null;
    } });
    for (const tpl of ["m/44'/501'/{n}'/0'", "m/44'/501'/{n}'"]) {
      jobs.push({ size: SEARCH_INDEXES, run: () => {
        for (let a = 0; a < SEARCH_INDEXES; a++) { const path = fillPath(tpl, a); if (same(sol(path))) return { path, account: a }; }
        return null;
      } });
    }
    for (const [tpl, note] of [["m/44'/501'/{n}'/0/0", 'secp256k1 derivation, key used for Solana'], ["m/501'/{n}'/0/0", 'old Sollet derivation']]) {
      jobs.push({ size: SEARCH_INDEXES, run: () => {
        for (let a = 0; a < SEARCH_INDEXES; a++) {
          const path = fillPath(tpl, a);
          if (same(secpSolAddress(seed, path))) return { path, account: a, note };
        }
        return null;
      } });
    }
  }

  const total = jobs.reduce((s, j) => s + j.size, 0);
  let checked = 0;
  for (const job of jobs) {
    const hit = job.run();
    checked += job.size;
    if (hit) return { chain: kind.chain, format: kind.format || null, ...hit, checked };
    yield { checked, total };
  }
  return null;
}

/* ════════════════════════════════════════════════════════════════
   SEED DIAGNOSIS — which word is wrong, and what it might have been
   ════════════════════════════════════════════════════════════════ */

/* Edit distance counting an exchange of two neighbouring letters as one
   mistake (the commonest slip when copying by hand). */
function editDistance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

/* Up to three list words close to a word that is not in the list: first
   those sharing its first four letters (BIP-39 words are unique by
   them), then the nearest ones. When the rest of the seed is known, fits()
   says whether a candidate makes the whole seed valid (its checksum): only
   those are kept, so the right word can no longer be crowded out by
   look-alikes, and the search may reach a little further (three mistakes). */
export function suggestWords(word, max = 3, fits = null) {
  const w = String(word || '').toLowerCase();
  if (!w) return [];
  const reach = fits ? 3 : 2;
  const scored = [];
  for (const cand of wordlist) {
    const prefix = w.length >= 4 && cand.slice(0, 4) === w.slice(0, 4);
    const dist = editDistance(w, cand);
    if (!(prefix || dist <= reach)) continue;
    if (fits && !fits(cand)) continue;
    scored.push({ cand, score: prefix ? Math.min(dist, 1) - 1 : dist });
  }
  scored.sort((x, y) => x.score - y.score || x.cand.localeCompare(y.cand));
  return scored.slice(0, max).map(x => x.cand);
}

/* When every word is in the list but the checksum fails: the single
   changes that would make the seed valid — a word swapped for a list word
   one letter away, or two neighbouring words in the other order. Several
   can fit by chance (a 12-word seed has only 4 check bits), so they are
   offered as leads to compare with the written backup, never applied. */
function checksumFixes(words, max = 6) {
  const fixes = [];
  const valid = (ws) => validateMnemonic(ws.join(' '), wordlist);
  for (let i = 0; i < words.length; i++) {
    for (const cand of wordlist) {
      if (cand === words[i] || editDistance(words[i], cand) !== 1) continue;
      const ws = words.slice(); ws[i] = cand;
      if (valid(ws)) fixes.push({ kind: 'word', position: i + 1, from: words[i], to: cand });
    }
  }
  for (let i = 0; i + 1 < words.length; i++) {
    if (words[i] === words[i + 1]) continue;
    const ws = words.slice(); [ws[i], ws[i + 1]] = [ws[i + 1], ws[i]];
    if (valid(ws)) fixes.push({ kind: 'swap', position: i + 1, from: words[i], to: words[i + 1] });
  }
  return fixes.slice(0, max);
}

/* What is wrong with a typed seed, in terms a person can act on:
   the number of words, each word not in the list (with its position and
   suggestions), or — when every word exists — the checksum. */
export function diagnoseMnemonic(text) {
  const norm = normalizeWords(text);
  const words = norm ? norm.split(' ') : [];
  const countOk = WORD_OPTIONS.includes(words.length);
  const bad = words.map((w, i) => (wordlist.includes(w) ? -1 : i)).filter(i => i >= 0);
  // A single unknown word in a seed of the right length: its suggestions
  // are only words that make the whole seed valid.
  const fitsAt = (i) => (cand) => { const ws = words.slice(); ws[i] = cand; return validateMnemonic(ws.join(' '), wordlist); };
  const checked = countOk && bad.length === 1;
  const unknown = bad.map(i => ({ position: i + 1, word: words[i], suggestions: suggestWords(words[i], 3, checked ? fitsAt(i) : null), checked }));
  const checksumOk = countOk && unknown.length === 0 && validateMnemonic(norm, wordlist);
  const fixes = (countOk && unknown.length === 0 && !checksumOk) ? checksumFixes(words) : [];
  return { words, count: words.length, countOk, unknown, checksumOk, valid: checksumOk, fixes };
}

/* ════════════════════════════════════════════════════════════════
   ELECTRUM SEEDS — read, never created

   Electrum (from version 2.0) has a seed format of its own. The words
   come from the same English list, but they are not BIP-39: the seed type
   is a prefix of HMAC-SHA512("Seed version", words), not a checksum, and
   the words become a seed with the salt "electrum" instead of "mnemonic".
   Electrum 1.x (2011–2014) used another list of 1,626 words and no BIP-32.
   Everything below follows Electrum's mnemonic.py, old_mnemonic.py and
   keystore.py, and is tested against Electrum's own test values.
   ════════════════════════════════════════════════════════════════ */

const CJK_INTERVALS = [
  [0x4E00, 0x9FFF], [0x3400, 0x4DBF], [0x20000, 0x2A6DF], [0x2A700, 0x2B73F], [0x2B740, 0x2B81F],
  [0xF900, 0xFAFF], [0x2F800, 0x2FA1D], [0x2E80, 0x2EFF], [0x2F00, 0x2FDF], [0x31C0, 0x31EF],
  [0x3200, 0x32FF], [0x3300, 0x33FF], [0x3040, 0x309F], [0x30A0, 0x30FF], [0x31F0, 0x31FF],
  [0xFF65, 0xFF9F], [0xAC00, 0xD7AF], [0x1100, 0x11FF], [0x3130, 0x318F], [0x3190, 0x319F],
  [0x31A0, 0x31BF], [0xA000, 0xA48F], [0xA490, 0xA4CF], [0x2FF0, 0x2FFF], [0x3000, 0x303F],
  [0xFE30, 0xFE4F], [0x1F200, 0x1F2FF],
];
const isCJK = (ch) => {
  const c = ch === undefined ? -1 : ch.codePointAt(0);
  return CJK_INTERVALS.some(([a, b]) => c >= a && c <= b);
};

/* Python's unicodedata.combining(c) != 0, which JavaScript cannot ask
   directly: a mark with a non-zero combining class that follows U+0345
   (class 240, the highest) is moved before it by canonical ordering. */
const isCombining = (c) => /\p{M}/u.test(c) && (c === '\u0345' || ('\u0345' + c).normalize('NFD') !== '\u0345' + c);

/* Electrum's normalize_text: NFKD, lower case, combining marks (accents)
   removed, single spaces, and no space between two CJK characters. */
export function electrumNormalize(text) {
  const s = Array.from(String(text || '').normalize('NFKD').toLowerCase()).filter(c => !isCombining(c)).join('')
    .split(/\s+/).filter(Boolean).join(' ');
  const ch = Array.from(s);
  return ch.filter((c, i) => !(c === ' ' && isCJK(ch[i - 1]) && isCJK(ch[i + 1]))).join('');
}

const OLD_N = ELECTRUM_OLD_WORDS.length;     // 1626
const OLD_INDEX = new Map(ELECTRUM_OLD_WORDS.map((w, i) => [w, i]));

/* Electrum 1.x words → the hex seed (old_mnemonic.mn_decode), or null if
   a word is not in that list. */
function electrumOldHex(words) {
  if (!words.every(w => OLD_INDEX.has(w))) return null;
  const mod = (a) => ((a % OLD_N) + OLD_N) % OLD_N;
  let out = '';
  for (let i = 0; i + 3 <= words.length; i += 3) {
    const [w1, w2, w3] = words.slice(i, i + 3).map(w => OLD_INDEX.get(w));
    const x = w1 + OLD_N * mod(w2 - w1) + OLD_N * OLD_N * mod(w3 - w2);
    out += x.toString(16).padStart(8, '0');
  }
  return out;
}

const SEED_PREFIXES = [['standard', '01'], ['segwit', '100'], ['2fa', '101'], ['2fa_segwit', '102']];

/* The Electrum seed type of some words, as Electrum's calc_seed_type:
   'old', 'standard', 'segwit', '2fa', '2fa_segwit', or '' if none. */
export function electrumSeedType(text) {
  const norm = electrumNormalize(text);
  if (!norm) return '';
  const words = norm.split(' ');
  if ((words.length === 12 || words.length === 24) && electrumOldHex(words) !== null) return 'old';
  const h = toHex(hmac(sha512, new TextEncoder().encode('Seed version'), new TextEncoder().encode(norm)));
  for (const [type, prefix] of SEED_PREFIXES) {
    if (!h.startsWith(prefix)) continue;
    // Electrum 2.7 changed 2FA derivation; it tells the two apart by length.
    if (type === '2fa' && !(words.length === 12 || words.length >= 20)) continue;
    return type;
  }
  return '';
}

/* The BIP-32 seed of an Electrum 2.0+ seed, with its optional extension
   (Electrum's "passphrase"), both normalised as Electrum does. */
export function electrumSeed(text, passphrase = '') {
  const enc = new TextEncoder();
  return pbkdf2(sha512, enc.encode(electrumNormalize(text)), enc.encode('electrum' + electrumNormalize(passphrase)), { c: 2048, dkLen: 64 });
}

export const ELECTRUM_TYPES = {
  standard:   { label: 'Standard', format: 'legacy', base: 'm',     note: 'Legacy addresses (1…)' },
  segwit:     { label: 'Segwit',   format: 'native', base: "m/0'",  note: 'Native SegWit addresses (bc1q…)' },
  old:        { label: 'Electrum 1.x', format: 'legacy', base: null, note: 'Legacy addresses (1…), from a seed made before 2014' },
  '2fa':        { label: '2FA', computed: false },
  '2fa_segwit': { label: '2FA Segwit', computed: false },
};

const bigFrom = (bytes) => BigInt('0x' + (toHex(bytes) || '0'));
const N_SECP = secp256k1.Point.CURVE().n;

/* An Electrum wallet read from its seed: what it is and how to list its
   addresses. Receiving addresses are on branch 0, change on branch 1. */
export function electrumWallet(text, passphrase = '') {
  const type = electrumSeedType(text);
  const t = ELECTRUM_TYPES[type];
  if (!t) throw new Error('NOT_ELECTRUM');
  if (t.computed === false) return { type, label: t.label, computed: false };

  if (type === 'old') {
    if (passphrase) throw new Error('OLD_NO_PASSPHRASE');
    const hexSeed = electrumOldHex(electrumNormalize(text).split(' '));
    const seedAscii = new TextEncoder().encode(hexSeed);
    let x = seedAscii;
    for (let i = 0; i < 100000; i++) {                // Electrum's stretch_key
      const b = new Uint8Array(x.length + seedAscii.length);
      b.set(x); b.set(seedAscii, x.length);
      x = sha256(b);
    }
    const secexp = bigFrom(x) % N_SECP;
    const mpkPoint = secp256k1.Point.BASE.multiply(secexp);
    const mpk = mpkPoint.toBytes(false).slice(1);       // 64 bytes, as Electrum shows it
    x.fill(0);
    // withKeys adds each address's private key: secexp + z, as an
    // uncompressed WIF (5…), the form Electrum exports for these wallets.
    const addresses = (change, from, count, withKeys = false) => {
      const out = [];
      for (let n = from; n < from + count; n++) {
        const msg = new TextEncoder().encode(`${n}:${change}:`);
        const b = new Uint8Array(msg.length + mpk.length);
        b.set(msg); b.set(mpk, msg.length);
        const z = bigFrom(sha256(sha256(b))) % N_SECP;
        const pub = mpkPoint.add(secp256k1.Point.BASE.multiply(z)).toBytes(false);
        const entry = { index: n, change, path: `Electrum 1.x, ${change ? 'change' : 'receiving'} #${n}`, address: b58check(0x00, hash160(pub)) };
        if (withKeys) {
          const k = (secexp + z) % N_SECP;
          const priv = Uint8Array.from(k.toString(16).padStart(64, '0').match(/../g).map(h => parseInt(h, 16)));
          entry.privateKey = toWIF(priv, false);
          priv.fill(0);
        }
        out.push(entry);
      }
      return out;
    };
    return { type, label: t.label, format: 'legacy', masterKey: toHex(mpk), masterKeyName: 'Master public key', addresses };
  }

  const root = HDKey.fromMasterSeed(electrumSeed(text, passphrase));
  const acct = t.base === 'm' ? root : root.derive(t.base);
  const branch = [acct.deriveChild(0), acct.deriveChild(1)];
  // withKeys adds each address's private key as Electrum exports it: a WIF,
  // with the "p2wpkh:" prefix for a Segwit wallet.
  const addresses = (change, from, count, withKeys = false) => {
    const out = [];
    for (let i = from; i < from + count; i++) {
      const node = branch[change].deriveChild(i);
      const entry = { index: i, change, path: `${t.base}/${change}/${i}`, address: btcAddressFromPubkey(node.publicKey, t.format) };
      if (withKeys) entry.privateKey = (type === 'segwit' ? 'p2wpkh:' : '') + toWIF(node.privateKey);
      out.push(entry);
    }
    return out;
  };
  const xpub = acct.publicExtendedKey;
  const fp = fingerprintHex(root);
  const origin = t.base === 'm' ? fp : `${fp}/0h`;
  const descriptor = withChecksum(type === 'standard' ? `pkh([${origin}]${xpub}/0/*)` : `wpkh([${origin}]${xpub}/0/*)`);
  // Electrum shows a Segwit wallet's key as a zpub.
  const masterKey = type === 'segwit' ? toZpub(xpub) : xpub;
  return { type, label: t.label, format: t.format, masterKey, masterKeyName: type === 'segwit' ? 'Master public key (zpub)' : 'Master public key (xpub)', descriptor, addresses };
}

function toZpub(xpub) {
  const raw = base58check.decode(xpub);
  const out = new Uint8Array(raw);
  out.set([0x04, 0xb2, 0x47, 0x46], 0);
  return base58check.encode(out);
}

/* Which receiving or change address of an Electrum wallet an address is:
   the first `perBranch` of each branch are searched. */
export function findElectrumAddress(wallet, text, perBranch = 200) {
  const target = String(text || '').trim();
  for (const change of [0, 1]) {
    for (let from = 0; from < perBranch; from += 50) {
      const hit = wallet.addresses(change, from, 50).find(a => a.address === target);
      if (hit) return hit;
    }
  }
  return null;
}

/* ════════════════════════════════════════════════════════════════
   WATCH-ONLY CHECK — addresses from a public key alone
   ════════════════════════════════════════════════════════════════ */

/* Reads a single-signature account key as shared by wallets: xpub,
   ypub (Nested SegWit) or zpub (Native SegWit). The result is the
   key re-labelled as a plain xpub, with the format its label suggests.
   An xpub does not say which format it was used with (Legacy and
   Taproot both use it): the format is then left for the person to pick. */
export function readPublicKey(input) {
  const s = String(input || '').replace(/\s+/g, '');
  let raw;
  try { raw = base58check.decode(s); } catch (_) { throw new KeyError('INVALID'); }
  if (raw.length !== 78) throw new KeyError('INVALID');
  const version = new DataView(raw.buffer, raw.byteOffset).getUint32(0, false);
  const kind = VERSIONS[version];
  if (kind === 'private') throw new KeyError('PRIVATE');
  if (kind === 'testnet') throw new KeyError('TESTNET');
  if (kind === 'Ypub' || kind === 'Zpub') throw new KeyError('MULTISIG_KEY');
  if (kind !== 'xpub' && kind !== 'ypub' && kind !== 'zpub') throw new KeyError('INVALID');
  if (raw[45] !== 0x02 && raw[45] !== 0x03) throw new KeyError('INVALID');
  const out = raw.slice();
  new DataView(out.buffer).setUint32(0, XPUB, false);
  const xpub = base58check.encode(out);
  let node;
  try { node = HDKey.fromExtendedKey(xpub); } catch (_) { throw new KeyError('INVALID'); }
  const format = kind === 'ypub' ? 'p2sh' : kind === 'zpub' ? 'native' : null;
  return { xpub, kind, format, depth: node.depth };
}

/* Addresses <key>/change/i. 'as' is a Bitcoin format, 'eth' or 'trx'. */
export function addressesFromXpub(xpub, as, change = 0, from = 0, count = 10) {
  const node = HDKey.fromExtendedKey(xpub).deriveChild(change);
  const out = [];
  for (let i = from; i < from + count; i++) {
    const pk = node.deriveChild(i).publicKey;
    let address;
    if (as === 'eth') address = toChecksumAddress(toHex(evmAddressBytes(pk)));
    else if (as === 'trx') address = b58check(0x41, evmAddressBytes(pk));
    else address = btcAddressFromPubkey(pk, BTC_FORMATS[as] ? as : 'native');
    out.push({ index: i, path: `…/${change}/${i}`, address });
  }
  return out;
}

/* Watch-only descriptor for a key read above (no key origin: the xpub
   alone does not say which seed or path it came from). */
export function xpubDescriptor(xpub, format) {
  const key = `${xpub}/0/*`;
  const body = { native: `wpkh(${key})`, taproot: `tr(${key})`, p2sh: `sh(wpkh(${key}))`, legacy: `pkh(${key})` }[format];
  if (!body) throw new Error('invalid format');
  return withChecksum(body);
}

/* ════════════════════════════════════════════════════════════════
   MULTISIG — BIP-48 (P2WSH), BIP-67 key sorting, sortedmulti
   ════════════════════════════════════════════════════════════════ */
export const MULTISIG_PATH = "m/48'/0'/0'/2'";
const MULTISIG_ORIGIN = '48h/0h/0h/2h';

export function deriveMultisigXpub(seed) {
  const master = HDKey.fromMasterSeed(new Uint8Array(seed));
  const acct = master.derive(MULTISIG_PATH);
  return { xpub: acct.publicExtendedKey, fingerprint: fingerprintHex(master), path: MULTISIG_PATH };
}

/* Extended-key version bytes (BIP-32, SLIP-132). */
const XPUB = 0x0488b21e;
const VERSIONS = {
  0x0488b21e: 'xpub', 0x02aa7ed3: 'Zpub',
  0x0488ade4: 'private', 0x049d7878: 'private', 0x04b2430c: 'private', 0x0295b005: 'private', 0x02aa7a99: 'private',
  0x049d7cb2: 'ypub', 0x04b24746: 'zpub', 0x0295b43f: 'Ypub',
  0x043587cf: 'testnet', 0x04358394: 'testnet', 0x044a5262: 'testnet', 0x045f1cf6: 'testnet',
  0x024289ef: 'testnet', 0x02575483: 'testnet', 0x044a4e28: 'testnet', 0x045f18bc: 'testnet',
  0x024285b5: 'testnet', 0x02575048: 'testnet',
};

export class KeyError extends Error {
  constructor(code, index) { super(code); this.code = code; this.index = index; }
}

/* Accepts what a co-signer can legitimately share — an xpub, or the
   Zpub that Electrum shows for native-SegWit multisig — and returns it
   as a plain xpub. Refuses private keys outright, testnet keys, and
   keys labelled for a different script type. */
export function normalizeXpub(input, index = 0) {
  const s = String(input || '').replace(/\s+/g, '');
  let raw;
  try { raw = base58check.decode(s); } catch (_) { throw new KeyError('INVALID', index); }
  if (raw.length !== 78) throw new KeyError('INVALID', index);
  const version = new DataView(raw.buffer, raw.byteOffset).getUint32(0, false);
  const kind = VERSIONS[version];
  if (kind === 'private') throw new KeyError('PRIVATE', index);
  if (kind === 'testnet') throw new KeyError('TESTNET', index);
  if (kind === 'ypub' || kind === 'zpub' || kind === 'Ypub') throw new KeyError('SCRIPT_TYPE', index);
  if (kind !== 'xpub' && kind !== 'Zpub') throw new KeyError('INVALID', index);
  if (raw[45] !== 0x02 && raw[45] !== 0x03) throw new KeyError('INVALID', index);   // must hold a public key
  const out = raw.slice();
  new DataView(out.buffer).setUint32(0, XPUB, false);
  const xpub = base58check.encode(out);
  try { HDKey.fromExtendedKey(xpub); } catch (_) { throw new KeyError('INVALID', index); }
  return xpub;
}

export function bip67Sort(pubkeys) {
  return [...pubkeys].sort((a, b) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  });
}

/* keys: strings (xpubs) or { xpub, fingerprint } objects. When the
   fingerprint is known it is written into the descriptor as key origin,
   which lets Sparrow and hardware wallets recognise their own key. */
export function multisigAddress(keys, threshold, index = 0) {
  const list = keys.map((k, i) => {
    const o = typeof k === 'string' ? { xpub: k } : k;
    return { xpub: normalizeXpub(o.xpub, i), fingerprint: o.fingerprint || null };
  });
  const n = list.length, m = threshold;
  if (n < 2) throw new KeyError('TOO_FEW');
  if (n > 15) throw new KeyError('TOO_MANY');
  if (!Number.isInteger(m) || m < 1 || m > n) throw new KeyError('THRESHOLD');
  // Duplicates are found by what determines the derived keys — chain code
  // and public key — not by the text: two xpubs that differ only in their
  // metadata (depth, parent fingerprint, child number, version) would give
  // the same signer twice, and one person could then spend a "2 of 3" alone.
  const seen = new Set();
  list.forEach((k, i) => {
    const id = toHex(base58check.decode(k.xpub).slice(13));
    if (seen.has(id)) throw new KeyError('DUPLICATE', i);
    seen.add(id);
  });

  const pubkeys = list.map(k => HDKey.fromExtendedKey(k.xpub).deriveChild(0).deriveChild(index).publicKey);
  const sorted = bip67Sort(pubkeys);
  // witness script: OP_m <pubkey>… OP_n OP_CHECKMULTISIG
  const script = new Uint8Array(3 + n * 34);
  let off = 0;
  script[off++] = 0x50 + m;
  for (const pk of sorted) { script[off++] = 0x21; script.set(pk, off); off += 33; }
  script[off++] = 0x50 + n;
  script[off++] = 0xae;
  const address = bech32.encode('bc', [0x00, ...bech32.toWords(sha256(script))]);
  const parts = list.map(k => (k.fingerprint ? `[${k.fingerprint}/${MULTISIG_ORIGIN}]` : '') + `${k.xpub}/0/*`);
  const descriptor = withChecksum(`wsh(sortedmulti(${m},${parts.join(',')}))`);
  return { address, descriptor, n, m };
}

/* ════════════════════════════════════════════════════════════════
   SLIP-39
   ════════════════════════════════════════════════════════════════ */
/* SLIP-39 accepts only printable ASCII in the passphrase. A different
   character would be silently mangled by the library on recovery. */
export const isSlip39Passphrase = (p) => /^[\x20-\x7e]*$/.test(p);

export function slip39Create(secret, m, n, passphrase) {
  if (!isSlip39Passphrase(passphrase)) throw new Error('SLIP39_PASSPHRASE');
  const arr = Array.from(secret);
  // Iteration exponent 1 (20,000 PBKDF2 rounds protecting the passphrase),
  // the default of Trezor's reference implementation; the extendable-backup
  // flag stays at the library default, 1, as the current SLIP-39 revision
  // recommends for new shares.
  const obj = slip39lib.fromArray(arr, { passphrase, threshold: 1, groups: [[m, n]], iterationExponent: 1, extendableBackupFlag: 1 });
  const shares = obj.fromPath('r/0').mnemonics;
  // Immediate check: every threshold-sized subset must give back the secret.
  // Better to stop now than to find out in ten years.
  const same = (a) => a.length === arr.length && Array.from(a).every((b, i) => b === arr[i]);
  const subsets = (arr2, k, start = 0, acc = [], out = []) => {
    if (acc.length === k) { out.push(acc.slice()); return out; }
    for (let i = start; i < arr2.length; i++) { acc.push(arr2[i]); subsets(arr2, k, i + 1, acc, out); acc.pop(); }
    return out;
  };
  for (const sub of subsets(shares, m)) {
    if (!same(slip39lib.recoverSecret(sub, passphrase))) throw new Error('internal check failed: the sheets do not reassemble the secret');
  }
  return shares;
}

export function slip39Recover(shares, passphrase) {
  if (!isSlip39Passphrase(passphrase)) throw new Error('SLIP39_PASSPHRASE');
  return Uint8Array.from(slip39lib.recoverSecret(shares, passphrase));
}

/* ════════════════════════════════════════════════════════════════
   POWERS-OF-2 GRID
   Every BIP-39 word has a number from 1 to 2048, written as a sum of
   the marked columns. Numbering starts at 1 so that no row is ever
   empty ("abandon" would otherwise have no marks at all).
   A SLIP-39 share uses its own dictionary of 1024 words (1 to 1024),
   so one column fewer.
   ════════════════════════════════════════════════════════════════ */
export const METAL_COLS = [2048, 1024, 512, 256, 128, 64, 32, 16, 8, 4, 2, 1];
export const SLIP39_METAL_COLS = METAL_COLS.slice(1);
export const slip39Wordlist = slip39helper.WORD_LIST;

export function metalRows(mnemonic, kind = 'bip39') {
  const list = kind === 'slip39' ? slip39Wordlist : wordlist;
  const cols = kind === 'slip39' ? SLIP39_METAL_COLS : METAL_COLS;
  return mnemonic.split(' ').map((w, i) => {
    const n = list.indexOf(w) + 1;
    if (n < 1) throw new Error(`Word not found in the dictionary: ${w}`);
    return { pos: i + 1, word: w, n, marks: cols.map(c => (n & c) !== 0) };
  });
}
