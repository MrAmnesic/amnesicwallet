#!/usr/bin/env node
/**
 * Interface test: opens the published file, dist/amnesicwallet.html, in
 * real browsers and uses it the way a person would, on a computer and on
 * phones.
 *
 * It runs in the three browser engines:
 *   - Chromium: Chrome, Edge, Brave, most Android browsers;
 *   - Firefox:  Firefox; and once more with Tor Browser's settings, the
 *               browser of Tails (privacy protections, Safer level);
 *   - WebKit:   Safari, and the browsers on an iPhone.
 *
 * For each browser and screen size it checks that:
 *   - the page loads with no error and asks the network for nothing;
 *   - the first screen offers the four kinds of wallet; a Classic wallet can
 *     be created from start to finish (passphrase choice, random typing,
 *     drawing, the words, the backup check, the addresses on all four
 *     networks), then a Shamir wallet (its parts and verification code) and,
 *     on the computer screen, a SLIP-39 wallet;
 *   - the words shown are a valid BIP-39 seed and the Bitcoin and Ethereum
 *     addresses shown are the ones that seed gives (recomputed here, outside
 *     the page);
 *   - "Check wallet" shows, for known seeds, the addresses computed
 *     independently with bip_utils / embit (tests/vectors/addresses.json);
 *   - a mistyped word is named with its position and the right word is
 *     offered; each network's own account and derivation buttons, Bitcoin
 *     change addresses, the search for an address and the check with a
 *     public key (a zpub, and a key on Ethereum's path) give the values in
 *     tests/vectors/paths.json;
 *   - a seed made by Electrum is recognised as such and shows the addresses
 *     Electrum's own tests give (tests/vectors/electrum.json);
 *   - no screen is wider than the display (nothing to scroll sideways).
 *
 * On a phone the test taps, and types as an on-screen keyboard does (text
 * arrives without key codes). Chromium also draws with a finger (touch
 * events); Playwright cannot move a finger in WebKit, so there the drawing
 * is done with the pointer. Playwright cannot emulate a phone in Firefox:
 * there the phone sizes are narrow windows, used with mouse and keyboard.
 *
 * Browsers: Playwright's (`npx playwright install chromium firefox webkit`).
 * "torbrowser" is Firefox again, with Tor Browser's settings (see BROWSERS).
 * BROWSERS=chromium,firefox limits the run to some of them; another
 * Chromium can be named with CHROMIUM_PATH.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium, firefox, webkit } from 'playwright';
import { validateMnemonic, mnemonicToSeedSync } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { bech32 } from '@scure/base';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FILE = path.join(ROOT, 'dist', 'amnesicwallet.html');
const URL = pathToFileURL(FILE).href;
const VECTORS = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'vectors', 'addresses.json'), 'utf8'));
const PATHS = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'vectors', 'paths.json'), 'utf8'));
const ELECTRUM = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'vectors', 'electrum.json'), 'utf8'));

const BROWSERS = {
  chromium: { name: 'Chromium', type: chromium, phone: 'finger' },
  firefox: { name: 'Firefox', type: firefox, phone: 'window' },
  webkit: { name: 'WebKit', type: webkit, phone: 'tap' },
  // Firefox set up as Tor Browser (the browser of Tails) at its "Safer"
  // security level: fingerprinting protection (coarse timers, spoofed
  // screen and keyboard, light theme), no WebGL, no WebRTC, no JIT, no
  // WebAssembly, no MathML, no SVG fonts. Tor Browser is a computer program:
  // a computer screen and the narrowest window.
  torbrowser: {
    name: 'Firefox as Tor Browser (Safer level)', type: firefox, phone: 'window', devices: [0, 2],
    prefs: {
      'privacy.resistFingerprinting': true,
      'webgl.disabled': true,
      'media.peerconnection.enabled': false,
      'javascript.options.ion': false,
      'javascript.options.baselinejit': false,
      'javascript.options.native_regexp': false,
      'javascript.options.wasm': false,
      'mathml.disabled': true,
      'gfx.font_rendering.opentype_svg.enabled': false,
    },
  },
};

const DEVICES = [
  { name: 'Computer (1366 × 768)', viewport: { width: 1366, height: 768 }, touch: false },
  { name: 'Phone (390 × 844)', viewport: { width: 390, height: 844 }, touch: true, scale: 3 },
  { name: 'Small phone (320 × 640)', viewport: { width: 320, height: 640 }, touch: true, scale: 2 },
];

/* ── Reference derivation, independent of the page ── */
function btcNativeAddress(seed) {
  const key = HDKey.fromMasterSeed(seed).derive("m/84'/0'/0'/0/0");
  const words = bech32.toWords(ripemd160(sha256(key.publicKey)));
  return bech32.encode('bc', [0, ...words]);
}
function ethAddress(seed) {
  const key = HDKey.fromMasterSeed(seed).derive("m/44'/60'/0'/0/0");
  const pub = secp256k1.getPublicKey(key.privateKey, false).slice(1);
  const hex = Buffer.from(keccak_256(pub).slice(-20)).toString('hex');
  const sum = Buffer.from(keccak_256(new TextEncoder().encode(hex))).toString('hex');
  return '0x' + [...hex].map((c, i) => (parseInt(sum[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
}

/* ── Reporting ── */
let passed = 0, failed = 0;
let step = '';   // named in the report if the run stops
function check(cond, label) {
  if (cond) { passed++; console.log('  ✓ ' + label); }
  else { failed++; console.log('  ✗ ' + label); }
}

/* ── Actions that behave like the device ── */
function actions(page, input) {
  const press = (locator) => (input.touch ? locator.tap() : locator.click());
  return {
    press,
    async pressText(text) { await press(page.getByText(text, { exact: false }).first()); },

    // Random typing until the page moves on (it needs 20 keys, 10 distinct,
    // over at least 5 seconds).
    async typeRandomly() {
      const field = page.locator('#type-inp');
      await field.waitFor();
      const keys = 'qwertyuiopasdfghjklzxcvbnm1234567890';
      for (let i = 0; i < 200 && (await field.count()); i++) {
        const k = keys[(i * 7) % keys.length];
        // A phone's on-screen keyboard delivers text without key codes.
        if (input.touch) await page.keyboard.insertText(k);
        else await page.keyboard.press(k);
        await page.waitForTimeout(300);
      }
    },

    // Drawing inside the box until the page moves on (8 seconds, 100 moves,
    // 1000 px and 8 changes of direction).
    async draw() {
      const area = page.locator('#mouse-area');
      await area.waitFor();
      const box = await area.boundingBox();
      const cdp = input.finger ? await page.context().newCDPSession(page) : null;
      const point = (i) => ({
        x: Math.round(box.x + box.width * (0.5 + 0.4 * Math.sin(i / 3))),
        y: Math.round(box.y + box.height * (0.5 + 0.4 * Math.sin(i / 5))),
      });
      if (cdp) await cdp.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [point(0)] });
      else { await page.mouse.move(point(0).x, point(0).y); }
      for (let i = 1; i < 400 && (await area.count()); i++) {
        const p = point(i);
        if (cdp) await cdp.send('Input.dispatchTouchEvent', { type: 'touchMove', touchPoints: [p] });
        else await page.mouse.move(p.x, p.y);
        await page.waitForTimeout(40);
      }
      if (cdp) await cdp.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] }).catch(() => {});
    },
  };
}

async function noSidewaysScroll(page) {
  return page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1);
}

/* ── One full run on one device ── */
async function run(browser, engine, device) {
  const input = {
    touch: device.touch && engine.phone !== 'window',
    finger: device.touch && engine.phone === 'finger',
  };
  console.log(`\n${engine.name} — ${device.name}` + (device.touch && !input.touch ? ', window only' : ''));
  const context = await browser.newContext({
    viewport: device.viewport,
    deviceScaleFactor: device.scale || 1,
    ...(input.touch ? { isMobile: true, hasTouch: true } : {}),
  });
  // Like Tor Browser (the browser of Tails), refuse to read a canvas back:
  // nothing the page shows may depend on it.
  await context.addInitScript(() => {
    const refuse = () => { throw new Error('canvas readback refused'); };
    HTMLCanvasElement.prototype.toDataURL = refuse;
    HTMLCanvasElement.prototype.toBlob = refuse;
    CanvasRenderingContext2D.prototype.getImageData = refuse;
  });
  const page = await context.newPage();
  const errors = [];
  const requests = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('request', (r) => { if (!/^(file|data|blob):/.test(r.url())) requests.push(r.url()); });
  const { press, pressText, typeRandomly, draw } = actions(page, input);
  const layout = [];
  const noteLayout = async (screen) => { if (!(await noSidewaysScroll(page))) layout.push(screen); };

  step = 'opening the page';
  await page.goto(URL);
  await page.locator('#gen-classic').waitFor();
  check(true, 'the page opens');
  await noteLayout('start');

  /* 1. Create a wallet */
  step = 'choosing the kind of wallet';
  check(await page.locator('.path-card').count() === 4, 'four kinds of wallet on the first screen');
  check(await page.locator('.path-recover').count() === 4, 'each kind says what it is recovered with');
  await press(page.locator('#gen-classic'));
  check(await page.locator('#seg-words').count() === 1 && await page.locator('#slip-n').count() === 0, 'Classic wallet: words only, no choice of standard');
  await press(page.locator('#gen-back'));
  check(await page.locator('.path-card').count() === 4, 'Back returns to the four kinds');
  await press(page.locator('#gen-classic'));
  await page.locator('#btn-generate').waitFor();
  await noteLayout('wallet settings');
  await press(page.locator('#btn-generate'));
  await press(page.locator('#pp-no'));
  await noteLayout('typing');
  step = 'typing at random';
  await typeRandomly();
  await noteLayout('drawing');
  step = 'drawing in the box';
  await draw();
  await page.locator('#seed-masked').waitFor({ timeout: 15000 });
  check(true, 'typing and drawing lead to the new wallet');
  check(await page.locator('.split-choice').count() === 0 && await page.locator('.keys-list').count() === 0, 'no backup choice: straight to the wallet');
  check(await page.locator('#btn-split-seed').count() === 1, 'Classic wallet: "Split into groups" is offered');
  step = 'showing the words';

  await press(page.locator('#btn-reveal-seed'));
  const words = (await page.locator('#seed-masked .word-slot').allInnerTexts())
    .map((t) => t.replace(/^\d+\s*/, '').trim());
  const mnemonic = words.join(' ');
  check(words.length === 12, 'the seed shows 12 words');
  check(validateMnemonic(mnemonic, wordlist), 'the words form a valid BIP-39 seed');
  await noteLayout('the words');
  const saveText = async (btn) => {
    const [d] = await Promise.all([page.waitForEvent('download'), press(btn)]);
    return fs.readFileSync(await d.path(), 'utf8');
  };
  const seedTxt = await saveText(page.locator('#btn-txt-seed'));
  check(seedTxt === mnemonic + '\r\n', "the seed's .txt is its words on one line, with no numbers, ready to paste");

  step = 'checking the backup';
  await press(page.locator('#btn-verify-backup'));
  await page.locator('#vrf-all').fill(mnemonic);
  await press(page.locator('#vrf-check'));
  check((await page.locator('#vrf-result').innerText()).includes('Backup confirmed'), 'the backup check accepts the right words');
  const wrong = [...words]; wrong[4] = wrong[4] === 'zoo' ? 'abandon' : 'zoo';
  await page.locator('#vrf-all').fill(wrong.join(' '));
  await press(page.locator('#vrf-check'));
  check((await page.locator('#vrf-result').innerText()).includes('does not match'), 'the backup check spots a wrong word');
  await press(page.locator('#vrf-skip'));

  step = 'calculating the addresses';
  await press(page.locator('#btn-select-all'));
  await press(page.locator('#btn-derive'));
  await page.locator('#results-card .addr-value').nth(3).waitFor();
  const shown = await page.locator('#results-card .addr-value').allInnerTexts();
  check(shown.length === 4, 'addresses on all four networks');
  const seed = mnemonicToSeedSync(mnemonic, '');
  check(shown[0] === btcNativeAddress(seed), 'the Bitcoin address is the one the seed gives');
  check(shown[1] === ethAddress(seed), 'the Ethereum address is the one the seed gives');
  await page.locator('#results-card .address-qr img').nth(3).waitFor();
  const qrs = await page.locator('#results-card .address-qr img').evaluateAll((els) => els.map((e) => e.getAttribute('src')));
  check(qrs.every((s) => s.startsWith('data:image/svg+xml;base64,')), 'every address has its QR code, drawn without a canvas');
  check(await page.locator('#results-card .addr-icon svg').count() === 4, "every network's symbol is drawn (SVG), not a font character");
  await noteLayout('addresses');

  /* 1b. A Shamir wallet (and, on the computer, a SLIP-39 wallet) */
  step = 'a Shamir wallet';
  await press(page.locator('#btn-reset'));
  await press(page.locator('#rs-yes'));
  check(await page.locator('.path-card').count() === 4, 'Generate a new wallet: back to the four kinds');
  await press(page.locator('#gen-shamir'));
  await page.locator('#sh-n').selectOption('4');
  await page.locator('#sh-m').selectOption('2');
  check((await page.locator('#sh-summary').innerText()).includes('4 parts'), 'Shamir wallet: the summary follows the choice');
  await noteLayout('Shamir settings');
  await press(page.locator('#btn-generate'));
  await press(page.locator('#pp-no'));
  await typeRandomly();
  await draw();
  await page.locator('.keys-list').waitFor({ timeout: 15000 });
  check(await page.locator('.keys-list .key-block').count() === 4, 'Shamir wallet: 4 parts, shown first');
  check(/Verification code: [0-9A-F]{4}/i.test(await page.locator('.ok-box').first().innerText()), 'Shamir wallet: verification code');
  check(await page.locator('.seed-locked').count() === 1 && await page.locator('#btn-split-seed').count() === 0, 'Shamir wallet: complete seed locked, no other split offered');
  await noteLayout('Shamir wallet');
  await press(page.locator('.pc-reveal').first());
  const part1 = (await page.locator('.keys-list .key-block').first().locator('.part-word').allInnerTexts()).map((t) => t.replace(/^\d+\s*/, '').trim());
  const code = (await page.locator('.ok-box').first().innerText()).match(/Verification code: ([0-9A-F]{4})/i)[1];
  const part1Txt = await saveText(page.locator('.pc-txt').first());
  check(part1Txt.split('\r\n')[0] === part1.join(' ') && part1Txt.trim().endsWith(`1 · ${code}`), "Shamir wallet: a part's .txt has its words on one line and, at the end, its number with the code");
  const allPartsTxt = await saveText(page.locator('#pc-txt-all'));
  check([1, 2, 3, 4].every((x) => allPartsTxt.includes(`${x} · ${code}`)) && allPartsTxt.startsWith(part1.join(' ') + '\r\n'), 'Shamir wallet: all parts in one .txt, each with its number');
  await press(page.locator('#pc-metal-all'));
  check((await page.locator('#mt-print').innerText()).includes('4 grids'), 'Shamir wallet: all parts in powers of 2, one grid each');
  await press(page.locator('#mt-close'));
  await press(page.locator('.pc-metal').first());
  check((await page.locator('.ov-card h3').innerText()).includes('Part 1 of 4') && (await page.locator('.ov-card').innerText()).includes(`1 · ${code}`), "Shamir wallet: a part's powers-of-2 grid carries its number");
  await press(page.locator('#mt-close'));
  check(await page.locator('#btn-watch').count() === 1, 'Shamir wallet: xpub and descriptor can be viewed with the seed locked');
  await press(page.locator('#btn-reset'));
  await press(page.locator('#rs-yes'));
  if (!device.touch) {
    step = 'a SLIP-39 wallet';
    await press(page.locator('#gen-slip39'));
    check(await page.locator('#seg-words').count() === 0 && await page.locator('#slip-n').count() === 1, 'SLIP-39 wallet: sheets and threshold');
    await press(page.locator('#btn-generate'));
    await press(page.locator('#pp-no'));
    await typeRandomly();
    await draw();
    await page.locator('.sl-reveal').first().waitFor({ timeout: 15000 });
    check(await page.locator('.sl-reveal').count() === 5, 'SLIP-39 wallet: 5 sheets');
    await press(page.locator('.sl-reveal').first());
    const sheet1 = (await page.locator('.keys-list .key-block').first().locator('.part-word').allInnerTexts()).map((t) => t.replace(/^\d+\s*/, '').trim());
    const sheet1Txt = await saveText(page.locator('.sl-txt').first());
    check(sheet1.length === 20 && sheet1Txt === sheet1.join(' ') + '\r\n', "SLIP-39 wallet: a sheet's .txt has its 20 words on one line");
    const allSheetsTxt = await saveText(page.locator('#slip-txt-all'));
    check(allSheetsTxt.split('\r\n').filter((l) => l.split(' ').length === 20).length === 5 && allSheetsTxt.startsWith(sheet1.join(' ') + '\r\n'), 'SLIP-39 wallet: all 5 sheets in one .txt, one line each');
    await press(page.locator('#slip-metal-all'));
    check((await page.locator('#mt-print').innerText()).includes('5 grids'), 'SLIP-39 wallet: all sheets in powers of 2, one grid each');
    await press(page.locator('#mt-close'));
    await press(page.locator('.sl-metal').first());
    check((await page.locator('.ov-card').innerText()).includes('SLIP-39 dictionary has a number from 1 to 1024'), "SLIP-39 wallet: a sheet's powers-of-2 grid uses the SLIP-39 dictionary");
    await press(page.locator('#mt-close'));
    await press(page.locator('#btn-watch'));
    check(/^[xz]pub/.test(await page.locator('#watch-panel code').first().innerText()), 'SLIP-39 wallet: xpub and descriptor can be viewed');
    await press(page.locator('#slip-reset'));
    await press(page.locator('#rs-yes'));

    step = 'a multisig vault, all keys mine';
    await press(page.locator('#gen-multisig'));
    await press(page.locator('#ms-pick-solo'));
    await press(page.locator('#msolo-gen'));
    await typeRandomly();
    await draw();
    await page.locator('.k-reveal').first().waitFor({ timeout: 15000 });
    check(await page.locator('.keys-list .key-block').count() === 3, 'multisig: 3 keys');
    await press(page.locator('.k-reveal').first());
    const key1 = (await page.locator('.keys-list .key-block').first().locator('.part-word').allInnerTexts()).map((t) => t.replace(/^\d+\s*/, '').trim());
    check(validateMnemonic(key1.join(' '), wordlist), 'multisig: a key is a valid BIP-39 seed');
    const key1Txt = await saveText(page.locator('.k-txt').first());
    check(key1Txt === key1.join(' ') + '\r\n', "multisig: a key's .txt has its 12 words on one line");
    const desc = (await page.locator('#msolo-copy-desc').locator('xpath=..').locator('code').innerText()).trim();
    await press(page.locator('.k-xpub').first());
    const key1Xpub = (await page.locator('.k-xpub-box code').first().innerText()).trim();
    const expectXpub = HDKey.fromMasterSeed(mnemonicToSeedSync(key1.join(' '), '')).derive("m/48'/0'/0'/2'").publicExtendedKey;
    check(key1Xpub === expectXpub && desc.includes(expectXpub), "multisig: a key's xpub is shown, is the one its seed gives, and is in the descriptor");
    const allKeysTxt = await saveText(page.locator('#msolo-txt-all'));
    check(allKeysTxt.split('\r\n').filter((l) => l.split(' ').length === 12).length === 3 && allKeysTxt.startsWith(key1.join(' ') + '\r\n') && allKeysTxt.trim().endsWith(desc), 'multisig: all keys in one .txt, one line each, ending with the descriptor');
    await press(page.locator('.k-metal').first());
    check((await page.locator('.ov-card h3').innerText()).includes('Key 1'), "multisig: a key's powers-of-2 grid");
    await press(page.locator('#mt-close'));
    await press(page.locator('#msolo-metal-all'));
    check((await page.locator('#mt-print').innerText()).includes('3 grids'), 'multisig: all keys in powers of 2, one grid each');
    await press(page.locator('#mt-close'));
    await press(page.locator('#msolo-restart'));
  }

  /* 2. Check wallet, with seeds whose addresses were computed elsewhere */
  for (const v of [VECTORS.seeds[0], VECTORS.seeds[VECTORS.seeds.length - 1]]) {
    step = 'Check wallet';
    const label = `${v.mnemonic.split(' ').length} words${v.passphrase ? ' + passphrase' : ''}`;
    await press(page.locator('.tab[data-tab="check"]'));
    if (await page.locator('#ctrl-seed').count()) await press(page.locator('#ctrl-seed'));
    if (await page.locator('#vf-clear').count()) await press(page.locator('#vf-clear'));
    await page.locator('#vf-words').fill(v.mnemonic);
    await page.locator('#vf-pass').fill(v.passphrase);
    for (const id of ['eth', 'trx', 'sol']) {
      if (!(await page.locator('#vf-chk-' + id).isChecked())) await press(page.locator(`label:has(#vf-chk-${id})`));
    }
    await press(page.locator('#vf-go'));
    await page.locator('#vf-results .addr-value').nth(3).waitFor();
    const got = await page.locator('#vf-results .addr-value').allInnerTexts();
    const want = [v.btc.native[0], v.eth, v.trx, v.sol];
    check(JSON.stringify(got) === JSON.stringify(want), `Check wallet (${label}): the four addresses match the independent values`);
    check((await page.locator('#vf-words').inputValue()) === v.mnemonic, `Check wallet (${label}): the words stay in their box`);
    check((await page.locator('#vf-pass').inputValue()) === v.passphrase, `Check wallet (${label}): the passphrase stays in its box`);
    check(await page.locator('#vf-chk-sol').isChecked(), `Check wallet (${label}): the networks chosen stay chosen`);
    const pk = page.locator('#vfc-btc .address-details .pk-value');
    check(!(await pk.innerText()).match(/[1-9A-HJ-NP-Za-km-z]{20}/), `Check wallet (${label}): the private key is masked at first`);
    await press(page.locator('#vfc-btc .address-details .pk-toggle'));
    const wif = await pk.innerText();
    if (v.mnemonic.endsWith('abandon about') && !v.passphrase) check(wif === 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d', 'the private key shown is the one of BIP-84');
    else check(/^[KL][1-9A-HJ-NP-Za-km-z]{51}$/.test(wif), `Check wallet (${label}): the private key is shown as a WIF`);
    await press(page.locator('#vfc-btc .address-details .pk-toggle'));
    check(!(await pk.innerText()).includes(wif), 'pressed again, it is masked');
    check(await page.locator('#vf-results .pk-value').count() === 4, 'one private key per network');
    await press(page.locator('#vfc-eth .help-dot[data-help="evm"]'));
    check((await page.locator('#help-pop').innerText()).includes('EVM-compatible'), 'the "?" next to the EVM networks explains them');
    await page.keyboard.press('Escape');
    await noteLayout('check wallet');
  }

  /* 2b. A mistyped word, other accounts, change, every path */
  {
    const v = PATHS.seeds[1];
    const at = (chain, tpl, account) => v.paths.find(r => r.chain === chain && r.template === tpl && r.account === account);
    step = 'Check wallet: a mistyped word';
    await press(page.locator('.tab[data-tab="check"]'));
    if (await page.locator('#vf-clear').count()) await press(page.locator('#vf-clear'));
    const words = v.mnemonic.split(' ');
    const typo = [...words]; typo[2] = words[2].slice(0, -1) + words[2].slice(-1).repeat(2);   // one letter doubled
    await page.locator('#vf-words').fill(typo.join(' '));
    await page.locator('#vf-pass').fill(v.passphrase);
    for (const id of ['eth', 'trx', 'sol']) {
      if (!(await page.locator('#vf-chk-' + id).isChecked())) await press(page.locator(`label:has(#vf-chk-${id})`));
    }
    await press(page.locator('#vf-go'));
    const diag = await page.locator('#vf-err').innerText();
    check(diag.includes('Word 3') && diag.includes(typo[2]), 'a mistyped word is named with its position');
    const fix = page.locator(`.vf-sugg[data-pos="3"][data-word="${words[2]}"]`);
    check(await fix.count() === 1, 'the right word is offered');
    await press(fix);
    check((await page.locator('#vf-words').inputValue()) === v.mnemonic, 'choosing it corrects the words');
    await press(page.locator('#vf-go'));
    await page.locator('#vf-results .addr-value').nth(3).waitFor();

    step = 'Check wallet: accounts, one network at a time';
    const card = (id) => page.locator('#vfc-' + id);
    check(await card('eth').locator('.der-seg .seg-btn').count() === 2, 'Ethereum, account 1: two different paths, no duplicate');
    check((await card('eth').locator('.der-seg .seg-btn').first().innerText()) === "m/44'/60'/0'/0/0", 'the buttons show the path itself');
    await press(card('eth').locator('.acct-btn[data-acct="1"]'));
    check((await card('eth').locator('.acct-num').innerText()) === '2', 'Ethereum on account 2');
    check((await card('btc').locator('.acct-num').innerText()) === '1', 'Bitcoin stays on account 1');
    check((await card('eth').locator('.addr-value').innerText()) === at('eth', "m/44'/60'/0'/0/{n}", 1).address, 'Ethereum account 2 (MetaMask) matches');
    await press(card('eth').locator('.der-seg .seg-btn[data-der="live"]'));
    check((await card('eth').locator('.addr-value').innerText()) === at('eth', "m/44'/60'/{n}'/0/0", 1).address, 'Ethereum account 2 (Ledger Live) matches');
    check((await card('eth').locator('.path-value').innerText()) === "m/44'/60'/1'/0/0", 'its derivation path is shown');
    await press(card('sol').locator('.acct-btn[data-acct="1"]'));
    check((await card('sol').locator('.addr-value').innerText()) === at('sol', "m/44'/501'/{n}'/0'", 1).address, 'Solana account 2 (Phantom) matches');
    await press(card('sol').locator('.der-seg .seg-btn[data-der="ledger"]'));
    check((await card('sol').locator('.addr-value').innerText()) === at('sol', "m/44'/501'/{n}'", 1).address, 'Solana account 2 (Ledger) matches');
    await press(card('sol').locator('.der-seg .seg-btn[data-der="sollet"]'));
    check((await card('sol').locator('.addr-value').innerText()) === v.solSollet['1'], 'Solana account 2 (old Sollet) matches');
    await press(card('sol').locator('.der-seg .seg-btn[data-der="secp44"]'));
    check((await card('sol').locator('.addr-value').innerText()) === v.solSecp44['1'], "Solana account 2 on m/44'/501'/1'/0/0 matches");
    await press(card('trx').locator('.der-seg .seg-btn[data-der="eth"]'));
    check((await card('trx').locator('.addr-value').innerText()) === at('trx', "m/44'/60'/0'/0/{n}", 0).address, "TRON on Ethereum's path matches");

    step = 'Check wallet: Bitcoin formats and change';
    await press(card('btc').locator('.acct-btn[data-acct="1"]'));
    await press(card('btc').locator('.der-seg .seg-btn[data-der="taproot"]'));
    check((await card('btc').locator('.addr-value').innerText()) === at('btc', "m/86'/0'/{n}'/0/0", 1).addresses.taproot, 'Bitcoin account 2, Taproot, matches');
    await press(card('btc').locator('.der-seg .seg-btn[data-der="native"]'));
    await press(card('btc').locator('.vf-more'));
    await press(card('btc').locator('.vf-branch .seg-btn[data-c="1"]'));
    const change = await card('btc').locator('.more-list .more-addr').first().innerText();
    check(await card('btc').locator('.more-list .more-row .pk-value').count() === 10, 'each address of the list has its private key');
    check(change.startsWith(v.change['native/1/1'][0]), 'account 2, first change address');
    await press(card('btc').locator('.der-seg .seg-btn[data-der="cross"]'));
    check((await card('btc').locator('.addr-value').innerText()) === at('btc', "m/44'/60'/{n}'/0/0", 1).addresses.native, "Bitcoin on Ethereum's path, account 2");
    check((await card('btc').locator('.more-list .more-addr').first().innerText()).startsWith(at('btc', "m/44'/60'/{n}'/1/0", 1).addresses.native), "and its first change address");
    await press(card('btc').locator('.acct-btn[data-acct="-1"]'));
    check((await card('btc').locator('.more-list .more-row').nth(1).locator('.more-addr').innerText()).includes("m/44'/60'/0'/1/1"), 'the list follows the account');
    await press(card('btc').locator('.vf-branch .seg-btn[data-c="0"]'));
    check((await card('btc').locator('.more-list .more-addr').nth(1).innerText()).startsWith(at('btc', "m/44'/60'/0'/0/{n}", 1).addresses.native), "address #1 on Ethereum's path (MetaMask's account 2)");
    await press(card('btc').locator('.vf-entry .seg-btn[data-entry="trx"]'));
    await press(card('btc').locator('.vf-fmt .seg-btn[data-fmt="taproot"]'));
    check((await card('btc').locator('.addr-value').innerText()) === at('btc', "m/44'/195'/0'/0/{n}", 0).addresses.taproot, "Bitcoin Taproot on TRON's path");
    check((await card('btc').locator('.watch-box').innerText()).includes('tr([') && (await card('btc').locator('.watch-box').innerText()).includes('/44h/195h/0h]'), "a watch-only descriptor for TRON's path");
    await press(card('btc').locator('.der-seg .seg-btn[data-der="other"]'));
    check((await card('btc').locator('.addr-value').innerText()) === at('btc', "m/{n}'/0/0", 0).addresses.legacy, 'BRD and MultiBit HD, in their legacy format');
    await press(card('btc').locator('.vf-entry .seg-btn[data-entry="postmix"]'));
    check(await card('btc').locator('.acct-btn[data-acct="1"]').isDisabled(), 'a Samourai account has no other accounts');
    check((await card('btc').locator('.addr-value').innerText()) === at('btc', "m/84'/0'/2147483646'/0/{n}", 0).addresses.native, 'Samourai Postmix');

    step = 'Check wallet: finding an address';
    await page.locator('#vf-find').fill(at('eth', "m/44'/60'/0'/{n}", 4).address);
    await press(page.locator('#vf-find-go'));
    await page.locator('#vf-find-out .ok-box, #vf-find-out .warn-box').waitFor({ timeout: 60000 });
    check((await page.locator('#vf-find-out').innerText()).includes("m/44'/60'/0'/4"), 'an address is found with its path');
    await noteLayout('check wallet, networks');
    await press(page.locator('#vf-clear'));

    step = 'Check wallet: an Electrum seed';
    const el = ELECTRUM.official.wallets.find(w => w.type === 'segwit' && !w.passphrase);
    await page.locator('#vf-words').fill(el.words);
    await page.locator('#vf-pass').fill('');
    await press(page.locator('#vf-go'));
    await page.locator('#vf-results .addr-value').first().waitFor();
    check((await page.locator('#vf-results h2').first().innerText()).includes('Electrum seed — Segwit'), 'an Electrum seed is recognised');
    check((await page.locator('#vf-words').inputValue()) === el.words, 'the Electrum words stay in their box');
    check(await page.locator('#vf-results .addr-value').first().innerText() === el.receiving[0], "its first address is the one Electrum's tests give");
    await press(page.locator('.el-branch .seg-btn[data-c="1"]'));
    check((await page.locator('.more-list .more-addr').first().innerText()).startsWith(el.change[0]), 'and its first change address');
    await press(page.locator('.more-list .more-row .pk-toggle').first());
    check((await page.locator('.more-list .more-row .pk-value').first().innerText()).startsWith('p2wpkh:'), 'an Electrum Segwit key is shown as Electrum writes it');
    await noteLayout('check wallet, Electrum');
    await press(page.locator('#vf-clear'));
  }

  /* 2c. Check with a public key only */
  {
    step = 'Check with a public key';
    await press(page.locator('#vf-back'));
    await press(page.locator('#ctrl-xpub'));
    const z = PATHS.xpubs.find(k => k.key.startsWith('zpub'));
    await page.locator('#xp-key').fill(z.key);
    await press(page.locator('#xp-go'));
    await page.locator('#xp-results .more-addr').nth(2).waitFor();
    const rec = (await page.locator('#xp-results .more-addr').allInnerTexts()).slice(0, 3).map(t => t.split('\n')[0]);
    check(JSON.stringify(rec) === JSON.stringify(z.receive.native), 'zpub: the receiving addresses match');
    await press(page.locator('#xp-branch .seg-btn[data-c="1"]'));
    check((await page.locator('#xp-results .more-addr').first().innerText()).startsWith(z.change.native[0]), 'zpub: the change addresses match');
    check((await page.locator('#xp-results').innerText()).includes(z.descriptor.native), 'zpub: the descriptor matches');
    const e = PATHS.xpubs.find(k => k.path === "m/44'/60'/0'");
    await page.locator('#xp-key').fill(e.key);
    await press(page.locator('#xp-go'));
    await press(page.locator('#xp-as .seg-btn[data-as="legacy"]'));
    check((await page.locator('#xp-results .more-addr').first().innerText()).startsWith(e.receive.legacy[0]), "a key on Ethereum's path: its Bitcoin addresses match");
    check(await page.locator('#xp-as .seg-btn').count() === 4, 'only the four Bitcoin formats are offered');
    await noteLayout('check with a public key');
    await page.locator('#xp-key').fill('xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu');
    await press(page.locator('#xp-go'));
    check((await page.locator('#xp-err').innerText()).includes('private'), 'a private key is refused');
    check(await page.locator('#xp-results .more-addr').count() === 0, 'and no address is shown for it');
  }

  /* 3. The guide */
  step = 'opening the guide';
  await press(page.locator('.tab[data-tab="guide"]'));
  await noteLayout('guide');

  check(layout.length === 0, 'nothing wider than the screen' + (layout.length ? ` (too wide: ${layout.join(', ')})` : ''));
  check(errors.length === 0, 'no error in the page' + (errors.length ? `: ${errors.join(' | ')}` : ''));
  check(requests.length === 0, 'no network request' + (requests.length ? `: ${requests.join(', ')}` : ''));
  await context.close();
}

const wanted = (process.env.BROWSERS || Object.keys(BROWSERS).join(',')).split(',').map((b) => b.trim()).filter(Boolean);
const unknown = wanted.filter((b) => !BROWSERS[b]);
if (!wanted.length || unknown.length) {
  console.error(`BROWSERS: unknown ${unknown.join(', ') || '(empty)'}; use ${Object.keys(BROWSERS).join(', ')}.`);
  process.exit(1);
}

for (const id of wanted) {
  const engine = BROWSERS[id];
  let browser;
  try {
    browser = await engine.type.launch({
      ...(id === 'chromium' && process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
      ...(engine.prefs ? { firefoxUserPrefs: engine.prefs } : {}),
    });
  } catch (e) {
    failed++;
    console.log(`\n${engine.name}\n  ✗ cannot start: ${e.message.split('\n')[0]}`);
    console.log(`    Install it with \`npx playwright install ${id}\`, or leave it out with BROWSERS=…`);
    continue;
  }
  try {
    for (const device of engine.devices ? engine.devices.map((i) => DEVICES[i]) : DEVICES) {
      try { await run(browser, engine, device); }
      catch (e) { failed++; console.log(`  ✗ stopped while ${step}: ` + e.message.split('\n')[0]); }
    }
  } finally {
    await browser.close();
  }
}
console.log(`\n${passed} checks passed, ${failed} failed.`);
process.exit(failed ? 1 : 0);
