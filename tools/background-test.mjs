#!/usr/bin/env node
// Unit test for extension/background.js: runs it against a stubbed `browser`
// object and checks the site allowlist (content script registration) and the
// pop-up guard (user activation, toolbar approval, cooldown).
// Usage: node tools/background-test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const source = readFileSync(path.join(here, '..', 'extension', 'background.js'), 'utf8');

const EXT_BASE = 'moz-extension://test-uuid/';
const POPUP = { id: 'ext-id', url: `${EXT_BASE}popup.html` };

// ---- stub browser ----------------------------------------------------------
function event() {
  const fns = [];
  return { addListener: (fn) => fns.push(fn), fire: (...a) => fns.map((fn) => fn(...a)), fns };
}

const state = {
  storage: {},
  registered: [],
  windowsCreated: 0,
  windowsRemoved: 0,
  nativePorts: [],
  badge: new Map(),
};

const onConnect = event();
const onMessage = event();
const storageChanged = event();

globalThis.browser = {
  runtime: {
    id: 'ext-id',
    getURL: (p) => EXT_BASE + p,
    onConnect, onMessage,
    onInstalled: event(),
    sendNativeMessage: async () => ({ version: 'test', bluetooth: true }),
    connectNative() {
      const p = { posted: [], onMessage: event(), onDisconnect: event(), postMessage(m) { this.posted.push(m); }, disconnect() {} };
      state.nativePorts.push(p);
      return p;
    },
  },
  storage: {
    local: {
      async get(defaults) { return Object.assign({}, defaults, structuredClone(state.storage)); },
      async set(obj) {
        const changes = {};
        for (const [k, v] of Object.entries(obj)) { changes[k] = { newValue: v }; state.storage[k] = structuredClone(v); }
        storageChanged.fire(changes, 'local');
      },
    },
    onChanged: storageChanged,
  },
  scripting: {
    async getRegisteredContentScripts({ ids }) { return state.registered.filter((s) => ids.includes(s.id)); },
    async unregisterContentScripts({ ids }) {
      for (const id of ids) assert.ok(state.registered.some((s) => s.id === id), `unregister unknown ${id}`);
      state.registered = state.registered.filter((s) => !ids.includes(s.id));
    },
    async registerContentScripts(list) {
      for (const s of list) assert.ok(!state.registered.some((r) => r.id === s.id), `duplicate id ${s.id}`);
      state.registered.push(...structuredClone(list));
    },
  },
  browserAction: {
    async setBadgeText({ text, tabId }) { state.badge.set(tabId, text); },
    async setBadgeBackgroundColor() {},
  },
  windows: {
    async create() { state.windowsCreated++; return { id: 100 + state.windowsCreated }; },
    async remove() { state.windowsRemoved++; },
    async update() {},
  },
  tabs: { async create() {} },
};
console.log = ((orig) => (...a) => { if (a[0] !== '[phone-passkeys]') orig(...a); })(console.log);

new Function(source)();

const tick = () => new Promise((r) => setTimeout(r, 0));
const settle = async () => { for (let i = 0; i < 5; i++) await tick(); };

function send(msg, sender = POPUP) {
  const results = onMessage.fire(msg, sender).filter((r) => r !== undefined);
  return results.length ? results[0] : undefined;
}

function pagePort(url = 'https://webauthn.io/', tabId = 7, frameId = 0, tabUrl = url) {
  const port = {
    name: 'phone-passkeys-request',
    sender: { url, frameId, tab: { id: tabId, windowId: 1, url: tabUrl } },
    replies: [],
    onMessage: event(),
    onDisconnect: event(),
    postMessage(m) { this.replies.push(m); },
  };
  onConnect.fire(port);
  return port;
}

function start(port, activated, rpId = 'webauthn.io', cmd = 'get') {
  const publicKey = cmd === 'create'
    ? { challenge: 'AA', rp: { id: rpId, name: 'x' }, user: { id: 'AA', name: 'u', displayName: 'u' } }
    : { challenge: 'AA', rpId };
  port.onMessage.fire({ type: 'start', requestId: 'r1', cmd, publicKey, activated });
}

function dialogPort() {
  const port = { name: 'phone-passkeys-dialog', posted: [], onMessage: event(), onDisconnect: event(), postMessage(m) { this.posted.push(m); } };
  onConnect.fire(port);
  return port;
}

let passed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.info(`ok   ${name}`); }
  catch (e) { console.info(`FAIL ${name}\n     ${e.stack}`); process.exitCode = 1; }
}

// ---- tests -----------------------------------------------------------------
await settle();

await test('no sites enabled: nothing is registered', async () => {
  assert.equal(state.registered.length, 0);
});

await test('enabling a site registers bridge.js (isolated) and page.js (MAIN) for it only', async () => {
  await send({ type: 'setSiteEnabled', origin: 'https://webauthn.io', enabled: true });
  await settle();
  assert.equal(state.registered.length, 2);
  const page = state.registered.find((s) => s.js[0] === 'page.js');
  const bridge = state.registered.find((s) => s.js[0] === 'bridge.js');
  assert.equal(page.world, 'MAIN');
  assert.equal(bridge.world, undefined);
  assert.deepEqual(page.matches, ['https://webauthn.io/*']);
  assert.deepEqual(bridge.matches, ['https://webauthn.io/*']);
});

await test('ports are dropped from match patterns; non-https origins are refused', async () => {
  await send({ type: 'setSiteEnabled', origin: 'http://localhost:8080', enabled: true });
  await assert.rejects(send({ type: 'setSiteEnabled', origin: 'http://example.com', enabled: true }));
  await settle();
  const page = state.registered.find((s) => s.js[0] === 'page.js');
  assert.deepEqual(page.matches.sort(), ['http://localhost/*', 'https://webauthn.io/*']);
  await send({ type: 'setSiteEnabled', origin: 'http://localhost:8080', enabled: false });
  await settle();
});

await test('"all sites" mode registers <all_urls>; switching back restores the list', async () => {
  await send({ type: 'setMode', mode: 'all' });
  await settle();
  assert.deepEqual(state.registered[0].matches, ['<all_urls>']);
  await send({ type: 'setMode', mode: 'allowlist' });
  await settle();
  assert.deepEqual(state.registered[0].matches, ['https://webauthn.io/*']);
  assert.equal(state.registered.length, 2);
});

await test('settings messages from content scripts are ignored', async () => {
  const r = send({ type: 'setMode', mode: 'all' }, { id: 'ext-id', url: 'https://evil.example/' });
  assert.equal(r, undefined);
  await settle();
  assert.deepEqual(state.registered[0].matches, ['https://webauthn.io/*']);
});

await test('request without user activation opens no window and waits behind the badge', async () => {
  const before = state.windowsCreated;
  const port = pagePort();
  start(port, false);
  await settle();
  assert.equal(state.windowsCreated, before);
  assert.equal(state.nativePorts.length, 0);
  assert.equal(state.badge.get(7), '1');
  const pending = await send({ type: 'getPending' });
  assert.equal(pending.rpId, 'webauthn.io');
  assert.equal(pending.reason, 'no-gesture');

  // A second request meanwhile is refused, still without a window.
  const port2 = pagePort();
  start(port2, false);
  await settle();
  assert.match(port2.replies[0].error.message, /already in progress/);
  assert.equal(state.windowsCreated, before);

  // Approving from the popup launches it.
  assert.equal(await send({ type: 'approvePending' }), true);
  await settle();
  assert.equal(state.windowsCreated, before + 1);
  assert.equal(state.nativePorts.length, 1);
  assert.equal(state.nativePorts[0].posted[0].origin, 'https://webauthn.io');
  assert.equal(state.badge.get(7), '');

  // The phone answers.
  state.nativePorts[0].onMessage.fire({ type: 'result', credential: { id: 'x' } });
  await settle();
  assert.deepEqual(port.replies.at(-1), { credential: { id: 'x' } });
  assert.equal(await send({ type: 'getPending' }), null);
});

await test('request with user activation opens the dialog directly', async () => {
  const before = state.windowsCreated;
  const port = pagePort();
  start(port, true);
  await settle();
  assert.equal(state.windowsCreated, before + 1);
  state.nativePorts.at(-1).onMessage.fire({ type: 'result', credential: { id: 'y' } });
  await settle();
  assert.deepEqual(port.replies.at(-1), { credential: { id: 'y' } });
});

await test('after the user cancels the dialog, the next request from that origin needs approval', async () => {
  const before = state.windowsCreated;
  const port = pagePort();
  start(port, true);
  await settle();
  assert.equal(state.windowsCreated, before + 1);
  const dialog = dialogPort();
  dialog.onMessage.fire({ type: 'cancel' });
  await settle();
  assert.equal(port.replies.at(-1).error.name, 'NotAllowedError');

  // Page retries immediately, even with a (still fresh) user activation.
  const retry = pagePort();
  start(retry, true);
  await settle();
  assert.equal(state.windowsCreated, before + 1, 'no second window');
  const pending = await send({ type: 'getPending' });
  assert.equal(pending.reason, 'cooldown');

  // Other origins are not affected.
  assert.equal(await send({ type: 'denyPending' }), true);
  await settle();
  assert.equal(retry.replies.at(-1).error.name, 'NotAllowedError');
  const other = pagePort('https://github.com/', 8);
  start(other, true);
  await settle();
  assert.equal(state.windowsCreated, before + 2);
  dialogPort().onMessage.fire({ type: 'useSecurityKey' });
  await settle();
  assert.deepEqual(other.replies.at(-1), { useNative: true });
});

await test('a page that goes away while waiting clears the badge', async () => {
  const port = pagePort('https://example.org/', 9);
  start(port, false);
  await settle();
  assert.equal(state.badge.get(9), '1');
  port.onDisconnect.fire();
  await settle();
  assert.equal(state.badge.get(9), '');
  assert.equal(await send({ type: 'getPending' }), null);
});

await test('top-level set is registered without allFrames', async () => {
  const page = state.registered.find((s) => s.id === 'phone-passkeys-page');
  assert.equal(page.allFrames, false);
  assert.equal(state.registered.length, 2);
});

await test('allowing frames of an origin adds an all-frames set, disjoint from the top set', async () => {
  await send({ type: 'setFrameAllowed', origin: 'https://idp.example', allowed: true });
  await send({ type: 'setFrameAllowed', origin: 'https://webauthn.io', allowed: true });
  await settle();
  assert.equal(state.registered.length, 2, 'webauthn.io moves to the frames set; the top set is empty');
  const frames = state.registered.find((s) => s.id === 'phone-passkeys-page-frames');
  assert.equal(frames.allFrames, true);
  assert.equal(frames.world, 'MAIN');
  assert.deepEqual(frames.matches.sort(), ['https://idp.example/*', 'https://webauthn.io/*']);
  await send({ type: 'setFrameAllowed', origin: 'https://webauthn.io', allowed: false });
  await settle();
  const top = state.registered.find((s) => s.id === 'phone-passkeys-page');
  assert.deepEqual(top.matches, ['https://webauthn.io/*']);
  assert.deepEqual(top.excludeMatches, ['https://idp.example/*']);
  assert.equal(state.registered.length, 4);
});

await test('"all sites" mode excludes frame-allowed origins from the top set', async () => {
  await send({ type: 'setMode', mode: 'all' });
  await settle();
  const top = state.registered.find((s) => s.id === 'phone-passkeys-page');
  assert.deepEqual(top.matches, ['<all_urls>']);
  assert.equal(top.allFrames, false);
  assert.deepEqual(top.excludeMatches, ['https://idp.example/*']);
  await send({ type: 'setMode', mode: 'allowlist' });
  await settle();
});

await test('setFrameAllowed from a content script is ignored', async () => {
  const r = send({ type: 'setFrameAllowed', origin: 'https://evil.example', allowed: true }, { id: 'ext-id', url: 'https://evil.example/' });
  assert.equal(r, undefined);
  await settle();
  const frames = state.registered.find((s) => s.id === 'phone-passkeys-page-frames');
  assert.ok(!frames.matches.includes('https://evil.example/*'));
});

await test('a request from a frame whose origin is not allowed is refused without a window', async () => {
  const before = state.windowsCreated;
  const port = pagePort('https://ads.example/frame', 11, 3, 'https://webauthn.io/');
  start(port, true, 'ads.example');
  await settle();
  assert.equal(state.windowsCreated, before);
  assert.equal(port.replies[0].error.name, 'NotAllowedError');
  assert.match(port.replies[0].error.message, /embedded frames/);
});

await test('a request from an allowed frame goes through and carries the top origin', async () => {
  const before = state.windowsCreated;
  const port = pagePort('https://idp.example/login', 12, 2, 'https://webauthn.io/');
  start(port, false, 'idp.example');
  await settle();
  const pending = await send({ type: 'getPending' });
  assert.equal(pending.origin, 'https://idp.example');
  assert.equal(pending.topOrigin, 'https://webauthn.io');
  assert.equal(pending.relatedOrigin, false);
  assert.equal(await send({ type: 'approvePending' }), true);
  await settle();
  assert.equal(state.windowsCreated, before + 1);
  assert.equal(state.nativePorts.at(-1).posted[0].topOrigin, 'https://webauthn.io');
  state.nativePorts.at(-1).onMessage.fire({ type: 'result', credential: { id: 'f' } });
  await settle();
  assert.deepEqual(port.replies.at(-1), { credential: { id: 'f' } });
});

await test('rpId of another site is flagged as a related-origin request; parent domains are not', async () => {
  const port = pagePort('https://login.example.com/', 13);
  start(port, false, 'example.com');
  await settle();
  let pending = await send({ type: 'getPending' });
  assert.equal(pending.relatedOrigin, false);
  assert.equal(pending.topOrigin, null);
  await send({ type: 'denyPending' });
  await settle();
  const port2 = pagePort('https://shop.example.org/', 14);
  start(port2, false, 'example.com', 'create');
  await settle();
  pending = await send({ type: 'getPending' });
  assert.equal(pending.relatedOrigin, true);
  assert.equal(pending.cmd, 'create');
  await send({ type: 'denyPending' });
  await settle();
});

await test('the displayed rp ID comes from the field the host uses (create: rp.id, get: rpId)', async () => {
  const port = pagePort('https://shop.example.org/', 15);
  // A create request carrying a decoy rpId next to the real rp.id.
  port.onMessage.fire({
    type: 'start', requestId: 'r9', cmd: 'create', activated: false,
    publicKey: { challenge: 'AA', rpId: 'shop.example.org', rp: { id: 'example.com', name: 'x' } },
  });
  await settle();
  let pending = await send({ type: 'getPending' });
  assert.equal(pending.rpId, 'example.com');
  assert.equal(pending.relatedOrigin, true);
  await send({ type: 'denyPending' });
  await settle();
  // A get request carrying a decoy rp.id next to the real rpId.
  const port2 = pagePort('https://shop.example.org/', 16);
  port2.onMessage.fire({
    type: 'start', requestId: 'r10', cmd: 'get', activated: false,
    publicKey: { challenge: 'AA', rpId: 'example.com', rp: { id: 'shop.example.org' } },
  });
  await settle();
  pending = await send({ type: 'getPending' });
  assert.equal(pending.rpId, 'example.com');
  assert.equal(pending.relatedOrigin, true);
  await send({ type: 'denyPending' });
  await settle();
});

console.info(`\n${passed} test(s) passed`);
