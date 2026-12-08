// Phone Passkeys - background script.
//
// Owns the lifecycle of one WebAuthn request at a time:
//   content bridge  --(runtime port)-->  background  --(native messaging)-->  host
//                                           |
//                                           +--(runtime port)--> dialog window (QR code UI)
//
// The origin used for the ceremony is taken from the port sender (the browser's
// own view of the frame), never from page-supplied data, so a page can only
// obtain credentials for its own origin.
'use strict';

const HOST_NAME = 'phone_passkeys_host';
const REQUEST_PORT = 'phone-passkeys-request';
const DIALOG_PORT = 'phone-passkeys-dialog';
const DIALOG_WIDTH = 460;
const DIALOG_HEIGHT = 820;
const ERROR_LINGER_MS = 7000;
const NATIVE_DISCONNECT_GRACE_MS = 1500;
const SETUP_URL = browser.runtime.getURL('setup.html');
const SETUP_THROTTLE_MS = 60 * 1000;
// A request without a fresh user gesture waits this long for approval from the
// toolbar popup before it is rejected.
const CONSENT_TIMEOUT_MS = 2 * 60 * 1000;
// After a dialog ends without a credential, further requests from the same
// origin need approval from the toolbar popup for this long, so a page that
// retries in a loop cannot keep reopening the window.
const COOLDOWN_MS = 15 * 1000;
const BADGE_COLOR = '#d93025';

let active = null;   // request currently being served
let current = null;  // most recent request (kept so the dialog can show a final error)
let setupShownAt = 0;
const cooldownUntil = new Map(); // origin -> timestamp (ms)

// ------------------------------------------------------- site permissions
//
// The content scripts are not declared in manifest.json. They are registered
// here, only for the sites the user enabled ("allowlist" mode) or for every
// site if the user opted into "all" mode. On every other site nothing from
// this extension runs, so pages cannot detect it (no patched
// navigator.credentials, no changed PublicKeyCredential capabilities).

// Two script sets with disjoint match lists, so no document gets page.js
// twice: "top" runs in top-level documents only; "frames" runs in every
// document (top-level and embedded) of the origins the user allowed in frames.
const SCRIPT_IDS = [
  'phone-passkeys-bridge', 'phone-passkeys-page',
  'phone-passkeys-bridge-frames', 'phone-passkeys-page-frames',
];
const DEFAULT_SETTINGS = { mode: 'allowlist', sites: [], frameSites: [] };

// Only origins WebAuthn can run on: https, or http://localhost for development.
function isSupportedOrigin(origin) {
  return typeof origin === 'string'
    && (origin.startsWith('https://') || /^http:\/\/localhost(:\d+)?$/.test(origin));
}

function cleanOrigins(list) {
  return Array.isArray(list)
    ? [...new Set(list.map(originOf).filter(isSupportedOrigin))].sort()
    : [];
}

async function getSettings() {
  const stored = await browser.storage.local.get(DEFAULT_SETTINGS);
  return {
    mode: stored.mode === 'all' ? 'all' : 'allowlist',
    sites: cleanOrigins(stored.sites),
    frameSites: cleanOrigins(stored.frameSites),
  };
}

// Match patterns cannot carry a port, so permissions are per scheme+host:
// a hostname pattern covers every port. siteKey() is the same granularity.
function siteKey(origin) {
  const u = new URL(origin);
  return `${u.protocol}//${u.hostname}`;
}

function patternsFor(origins) {
  return [...new Set(origins.map((origin) => `${siteKey(origin)}/*`))];
}

function topMatches(settings) {
  return settings.mode === 'all' ? ['<all_urls>'] : patternsFor(settings.sites);
}

function frameAllowed(settings, origin) {
  const key = siteKey(origin);
  return settings.frameSites.some((o) => siteKey(o) === key);
}

function scriptSet(ids, matches, allFrames, excludeMatches) {
  const common = { matches, runAt: 'document_start', allFrames, persistAcrossSessions: false };
  if (excludeMatches && excludeMatches.length) common.excludeMatches = excludeMatches;
  return [
    { id: ids[0], js: ['bridge.js'], ...common },
    { id: ids[1], js: ['page.js'], world: 'MAIN', ...common },
  ];
}

async function syncContentScripts() {
  const settings = await getSettings();
  const framePatterns = patternsFor(settings.frameSites);
  // Origins allowed in frames get the all-frames set (which also covers their
  // top-level documents), so they are excluded from the top-only set.
  const top = topMatches(settings).filter((p) => !framePatterns.includes(p));
  const registered = await browser.scripting.getRegisteredContentScripts({ ids: SCRIPT_IDS });
  if (registered.length) {
    await browser.scripting.unregisterContentScripts({ ids: registered.map((s) => s.id) });
  }
  const scripts = [];
  if (top.length) scripts.push(...scriptSet(SCRIPT_IDS.slice(0, 2), top, false, framePatterns));
  if (framePatterns.length) scripts.push(...scriptSet(SCRIPT_IDS.slice(2), framePatterns, true));
  if (!scripts.length) {
    log('no sites enabled; content scripts unregistered');
    return;
  }
  // persistAcrossSessions is false: the persistent background page runs this
  // again on every browser start, from the settings in storage.
  await browser.scripting.registerContentScripts(scripts);
  log(`content scripts registered: top-level documents of ${settings.mode === 'all' ? 'all sites' : top.join(', ') || 'none'}`
    + `; all frames of ${framePatterns.join(', ') || 'none'}`);
}

// Serialise syncs so overlapping storage changes cannot interleave the
// unregister/register pairs (which would leave page.js registered twice).
let syncChain = Promise.resolve();
function scheduleSync() {
  syncChain = syncChain.then(syncContentScripts).catch((e) => log('content script sync failed', e));
  return syncChain;
}

browser.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && (changes.mode || changes.sites || changes.frameSites)) scheduleSync();
});
scheduleSync();

async function setSiteEnabled(origin, enabled) {
  origin = originOf(origin);
  if (!isSupportedOrigin(origin)) throw new Error('Passkeys only work on https sites (or http://localhost).');
  const settings = await getSettings();
  const sites = new Set(settings.sites);
  if (enabled) sites.add(origin); else sites.delete(origin);
  await browser.storage.local.set({ sites: [...sites].sort() });
  await scheduleSync();
  return getSettings();
}

// Lets passkey requests from frames (iframes) of `origin` through. The popup
// offers this for the frames it finds on the current page.
async function setFrameAllowed(origin, allowed) {
  origin = originOf(origin);
  if (!isSupportedOrigin(origin)) throw new Error('Passkeys only work on https sites (or http://localhost).');
  const settings = await getSettings();
  const frameSites = new Set(settings.frameSites.filter((o) => siteKey(o) !== siteKey(origin)));
  if (allowed) frameSites.add(origin);
  await browser.storage.local.set({ frameSites: [...frameSites].sort() });
  await scheduleSync();
  return getSettings();
}

async function setMode(mode) {
  await browser.storage.local.set({ mode: mode === 'all' ? 'all' : 'allowlist' });
  await scheduleSync();
  return getSettings();
}

// ------------------------------------------------------------- badge

function setBadge(req, on) {
  if (req.tabId == null) return;
  browser.browserAction.setBadgeText({ text: on ? '1' : '', tabId: req.tabId }).catch(() => {});
  if (on) browser.browserAction.setBadgeBackgroundColor({ color: BADGE_COLOR, tabId: req.tabId }).catch(() => {});
}

function log(...args) {
  console.log('[phone-passkeys]', ...args);
}

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch (e) {
    return null;
  }
}

function rpIdCoversHost(rpId, host) {
  const r = String(rpId).toLowerCase().replace(/\.$/, '');
  const h = String(host).toLowerCase().replace(/\.$/, '');
  return h === r || h.endsWith(`.${r}`);
}

function errorReply(name, message) {
  return { error: { name, message } };
}

browser.runtime.onConnect.addListener((port) => {
  if (port.name === REQUEST_PORT) onRequestPort(port);
  else if (port.name === DIALOG_PORT) onDialogPort(port);
});

// --------------------------------------------------------- setup & status

browser.runtime.onInstalled.addListener((details) => {
  if (details.reason === 'install') openSetup(true);
});

// Spawns the host once to see whether it is installed and Bluetooth works.
async function pingHost() {
  try {
    const reply = await browser.runtime.sendNativeMessage(HOST_NAME, { type: 'ping' });
    return {
      installed: true,
      version: reply && reply.version ? String(reply.version) : null,
      bluetooth: !!(reply && reply.bluetooth),
    };
  } catch (e) {
    return { installed: false, error: e && e.message ? e.message : String(e) };
  }
}

async function openSetup(force) {
  const now = Date.now();
  if (!force && now - setupShownAt < SETUP_THROTTLE_MS) return;
  setupShownAt = now;
  try {
    await browser.tabs.create({ url: SETUP_URL });
  } catch (e) {
    log('could not open the setup page', e);
  }
}

// Only the extension's own pages (popup, setup) may change settings or answer
// a pending request; content scripts run with the page's URL and are refused.
function fromExtensionPage(sender) {
  return !!(sender && sender.id === browser.runtime.id
    && typeof sender.url === 'string' && sender.url.startsWith(browser.runtime.getURL('')));
}

function pendingSummary() {
  const req = active;
  if (!req || req.state !== 'awaiting-consent') return null;
  return {
    cmd: req.cmd, rpId: req.rpId, origin: req.origin, topOrigin: req.topOrigin,
    relatedOrigin: req.relatedOrigin, tabId: req.tabId, reason: req.consentReason,
  };
}

browser.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || typeof msg !== 'object') return undefined;
  if (!fromExtensionPage(sender)) return undefined;
  switch (msg.type) {
    case 'hostStatus': return pingHost();
    case 'openSetup': return openSetup(true).then(() => true);
    case 'getSettings': return getSettings();
    case 'setSiteEnabled': return setSiteEnabled(msg.origin, !!msg.enabled);
    case 'setMode': return setMode(msg.mode);
    case 'setFrameAllowed': return setFrameAllowed(msg.origin, !!msg.allowed);
    case 'getPending': return Promise.resolve(pendingSummary());
    case 'approvePending': {
      const req = active;
      if (!req || req.state !== 'awaiting-consent') return Promise.resolve(false);
      launch(req);
      return Promise.resolve(true);
    }
    case 'denyPending': {
      const req = active;
      if (!req || req.state !== 'awaiting-consent') return Promise.resolve(false);
      finish(req, errorReply('NotAllowedError', 'The request was denied.'), { dismissed: true });
      return Promise.resolve(true);
    }
    default: return undefined;
  }
});

// ------------------------------------------------------------ page requests

function onRequestPort(port) {
  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'start') {
      startRequest(port, msg);
    } else if (msg.type === 'cancel' && active && active.requestPort === port) {
      finish(active, errorReply('AbortError', 'The operation was aborted.'));
    }
  });
  port.onDisconnect.addListener(() => {
    if (active && active.requestPort === port) finish(active, null);
  });
}

async function startRequest(port, msg) {
  const sender = port.sender || {};
  const origin = originOf(sender.url);
  if (!origin || !(origin.startsWith('https://') || /^http:\/\/localhost(:\d+)?$/.test(origin))) {
    port.postMessage(errorReply('SecurityError', 'Phone Passkeys only works on https pages (or http://localhost).'));
    return;
  }
  const topOrigin = sender.tab && sender.tab.url ? originOf(sender.tab.url) : origin;
  const inFrame = (sender.frameId || 0) !== 0;
  const crossOrigin = inFrame && !!topOrigin && topOrigin !== origin;

  // Requests from frames only for origins the user allowed in frames. The
  // content scripts are not injected into other frames anyway; this is a
  // second check in case they ever are.
  if (inFrame && !frameAllowed(await getSettings(), origin)) {
    log(`refused request from a frame of ${origin} (frames not allowed for it)`);
    port.postMessage(errorReply('NotAllowedError', 'Passkey requests from embedded frames are not enabled for this site.'));
    return;
  }

  if (active) {
    port.postMessage(errorReply('NotAllowedError', 'Another passkey request is already in progress.'));
    return;
  }

  const publicKey = msg.publicKey && typeof msg.publicKey === 'object' ? msg.publicKey : {};
  // Read rp ID from the field the host will actually use for this command
  // (create: rp.id, get: rpId), so what the dialog shows, including the
  // related-origin warning, cannot be steered by an unused extra field.
  const cmd = msg.cmd === 'create' ? 'create' : 'get';
  const declaredRpId = cmd === 'create' ? publicKey.rp && publicKey.rp.id : publicKey.rpId;
  const rpId = String(declaredRpId || new URL(origin).hostname);

  const req = {
    id: String(msg.requestId),
    cmd,
    origin,
    topOrigin: crossOrigin ? topOrigin : null,
    rpId,
    // rpId is not this origin's host or a parent domain of it: the host will
    // only accept it if https://<rpId>/.well-known/webauthn lists this origin
    // (Related Origin Requests). Shown to the user as a warning.
    relatedOrigin: !rpIdCoversHost(rpId, new URL(origin).hostname),
    requestPort: port,
    tabId: sender.tab ? sender.tab.id : null,
    tabWindowId: sender.tab ? sender.tab.windowId : null,
    publicKey,
    nativePort: null,
    dialogWindowId: null,
    dialogPort: null,
    state: 'starting',
    detail: null,
    qrSvg: null,
    done: false,
    lingering: false,
    hostResponded: false,
    launched: false,
    consentTimer: null,
    consentReason: null,
  };
  active = req;
  current = req;
  log(`start ${req.cmd} for ${rpId} (${origin}${crossOrigin ? ' in ' + topOrigin : ''})`);

  // Pop-up guard. `activated` is read by bridge.js in the extension's isolated
  // world, so the page cannot fake it. Without a fresh click/keypress, or right
  // after the user dismissed a dialog for this origin, no window is opened:
  // the request waits for approval from the toolbar popup (badge on the icon).
  const now = Date.now();
  for (const [o, until] of cooldownUntil) if (until <= now) cooldownUntil.delete(o);
  const coolingDown = (cooldownUntil.get(origin) || 0) > now;
  if (msg.activated !== true || coolingDown) {
    req.state = 'awaiting-consent';
    req.consentReason = coolingDown ? 'cooldown' : 'no-gesture';
    setBadge(req, true);
    req.consentTimer = setTimeout(() => {
      finish(req, errorReply('NotAllowedError', 'The operation either timed out or was not allowed.'));
    }, CONSENT_TIMEOUT_MS);
    log(`waiting for approval from the toolbar (${req.consentReason})`);
    return;
  }
  launch(req);
}

// Starts the native host and opens the QR dialog for a request.
async function launch(req) {
  if (req.done || req.launched) return;
  req.launched = true;
  req.state = 'starting';
  if (req.consentTimer) { clearTimeout(req.consentTimer); req.consentTimer = null; }
  setBadge(req, false);
  const { origin, publicKey } = req;

  let native;
  try {
    native = browser.runtime.connectNative(HOST_NAME);
  } catch (e) {
    finish(req, errorReply('NotAllowedError', `Phone Passkeys native host could not be started: ${e.message}`), {
      linger: true,
      detail: `The native host could not be started (${e.message}). Run install.sh and restart the browser.`,
    });
    return;
  }
  req.nativePort = native;
  native.onMessage.addListener((m) => onNativeMessage(req, m));
  native.onDisconnect.addListener((p) => {
    if (req.done) return;
    const err = p.error || browser.runtime.lastError;
    const message = err && err.message ? err.message : 'the native host exited unexpectedly';
    if (!req.hostResponded) {
      // The host is not installed or cannot start. Hand the request back to the
      // browser so built-in authenticators keep working, and show the setup page.
      log(`native host unavailable (${message}); falling back to the browser`);
      finish(req, { useNative: true });
      openSetup(false);
      return;
    }
    finish(req, errorReply('NotAllowedError', `Phone Passkeys: ${message}`), {
      linger: true,
      detail: `Native host error: ${message}. Run install.sh to (re)install the host, then restart the browser.`,
    });
  });
  native.postMessage({
    type: 'start',
    id: req.id,
    cmd: req.cmd,
    origin,
    topOrigin: req.topOrigin || undefined,
    options: publicKey,
  });

  try {
    const win = await browser.windows.create({
      url: browser.runtime.getURL('dialog.html'),
      type: 'popup',
      width: DIALOG_WIDTH,
      height: DIALOG_HEIGHT,
    });
    req.dialogWindowId = win.id;
    if (req.done && !req.lingering) closeDialog(req);
  } catch (e) {
    log('could not open the dialog window', e);
  }
}

function onNativeMessage(req, m) {
  if (!m || typeof m !== 'object' || req.done) return;
  req.hostResponded = true;
  switch (m.type) {
    case 'qr':
      req.qrSvg = m.svg;
      setDialogState(req, 'waiting', null);
      break;
    case 'state':
      setDialogState(req, m.state, m.detail || null);
      break;
    case 'result':
      finish(req, { credential: m.credential }, { completed: true });
      break;
    case 'error':
      finish(req, errorReply(m.name || 'NotAllowedError', m.message || 'The operation failed.'), {
        linger: m.name !== 'AbortError',
        detail: m.message,
      });
      break;
    case 'log':
      log('host:', m.message);
      break;
    default:
      break;
  }
}

function finish(req, reply, opts = {}) {
  if (req.done) return;
  req.done = true;
  if (active === req) active = null;
  if (req.consentTimer) { clearTimeout(req.consentTimer); req.consentTimer = null; }
  setBadge(req, false);

  // A dialog that ended without a credential (cancelled, declined, timed out,
  // aborted by the page), or a denied approval: hold this origin's next
  // requests behind the toolbar approval for a while.
  if (reply && reply.error && (req.launched || opts.dismissed)) {
    cooldownUntil.set(req.origin, Date.now() + COOLDOWN_MS);
  }

  if (reply) {
    try { req.requestPort.postMessage(reply); } catch (e) { /* page went away */ }
  }

  const native = req.nativePort;
  if (native) {
    if (!opts.completed) {
      try { native.postMessage({ type: 'cancel', id: req.id }); } catch (e) { /* already gone */ }
    }
    // Give the host a moment to tell the phone the session ended cleanly.
    setTimeout(() => { try { native.disconnect(); } catch (e) { /* ignore */ } }, NATIVE_DISCONNECT_GRACE_MS);
  }

  if (opts.linger) {
    req.lingering = true;
    setDialogState(req, 'error', opts.detail || (reply && reply.error && reply.error.message) || 'Something went wrong.');
    setTimeout(() => closeDialog(req), ERROR_LINGER_MS);
  } else {
    closeDialog(req);
  }

  // Only hand focus back if we took it (a dialog was opened).
  if (req.launched && req.tabWindowId != null) {
    browser.windows.update(req.tabWindowId, { focused: true }).catch(() => {});
  }
}

// ------------------------------------------------------------------ dialog

function snapshot(req) {
  return {
    type: 'update',
    cmd: req.cmd,
    rpId: req.rpId,
    origin: req.origin,
    topOrigin: req.topOrigin,
    relatedOrigin: req.relatedOrigin,
    state: req.state,
    detail: req.detail,
    qrSvg: req.qrSvg,
  };
}

function setDialogState(req, state, detail) {
  req.state = state;
  req.detail = detail;
  if (req.dialogPort) {
    try { req.dialogPort.postMessage(snapshot(req)); } catch (e) { /* dialog closed */ }
  }
}

function closeDialog(req) {
  const id = req.dialogWindowId;
  req.dialogWindowId = null;
  if (id != null) browser.windows.remove(id).catch(() => {});
}

function onDialogPort(port) {
  const req = current;
  if (!req) {
    try { port.postMessage({ type: 'close' }); } catch (e) { /* ignore */ }
    return;
  }
  req.dialogPort = port;
  port.postMessage(snapshot(req));

  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'cancel') {
      if (!req.done) finish(req, errorReply('NotAllowedError', 'The operation either timed out or was not allowed.'));
      else closeDialog(req);
    } else if (msg.type === 'useSecurityKey') {
      if (!req.done) finish(req, { useNative: true });
    } else if (msg.type === 'close') {
      closeDialog(req);
    }
  });

  port.onDisconnect.addListener(() => {
    if (req.dialogPort === port) req.dialogPort = null;
    req.dialogWindowId = null;
    if (!req.done) finish(req, errorReply('NotAllowedError', 'The operation either timed out or was not allowed.'));
  });
}
