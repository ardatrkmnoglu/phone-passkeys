'use strict';
/* global RequestInfo */
const $ = (id) => document.getElementById(id);
const status = $('status');

function line(className, text) {
  const el = document.createElement('p');
  el.className = className;
  el.textContent = text;
  status.appendChild(el);
}

browser.runtime.sendNativeMessage('phone_passkeys_host', { type: 'ping' }).then((reply) => {
  status.replaceChildren();
  const bt = reply && reply.bluetooth;
  line(bt ? 'ok' : 'bad',
    `Native host v${reply && reply.version ? reply.version : '?'} is installed. Bluetooth: ${bt ? 'available' : 'not available (needed to confirm the phone is nearby)'}.`);
  if (reply && reply.sandbox) {
    line(reply.sandboxed ? 'ok' : 'bad', `Sandbox: ${reply.sandbox}`);
  }
  if (reply && reply.debug) {
    line('warn', 'Debug logging is on: the host is writing a detailed log to ~/.cache/phone-passkeys/host.log. '
      + 'It turns itself off within an hour, or remove ~/.config/phone-passkeys/debug now.');
  }
}).catch((err) => {
  status.replaceChildren();
  line('bad', `Native host not reachable (${err && err.message}). Run install.sh from the project folder and restart the browser.`);
});

$('setup').addEventListener('click', (e) => {
  e.preventDefault();
  browser.runtime.sendMessage({ type: 'openSetup' }).finally(() => window.close());
});

// ------------------------------------------------------- pending request

async function showPending() {
  const pending = await browser.runtime.sendMessage({ type: 'getPending' });
  $('pending').hidden = !pending;
  if (!pending) return;
  RequestInfo.render(pending, {
    origin: 'pending-origin', action: 'pending-action', frame: 'pending-frame', related: 'pending-related',
  });
  $('pending-why').textContent = pending.reason === 'cooldown'
    ? 'It asked again right after a passkey window was closed, so it waits for you here.'
    : 'It asked without a click on the page, so it waits for you here.';
}

$('approve').addEventListener('click', async () => {
  await browser.runtime.sendMessage({ type: 'approvePending' });
  window.close();
});
$('deny').addEventListener('click', async () => {
  await browser.runtime.sendMessage({ type: 'denyPending' });
  window.close();
});

// ---------------------------------------------------------- site toggle

function supportedOrigin(url) {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:' || (u.protocol === 'http:' && u.hostname === 'localhost')) return u.origin;
  } catch (e) { /* not a web page */ }
  return null;
}

// Same granularity as the match patterns: scheme + hostname, any port.
function siteKey(origin) {
  const u = new URL(origin);
  return `${u.protocol}//${u.hostname}`;
}

async function reloadAndClose(tabId) {
  // Content scripts only reach documents loaded after the change.
  await browser.tabs.reload(tabId);
  window.close();
}

async function showSite() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  const origin = tab && supportedOrigin(tab.url);
  const settings = await browser.runtime.sendMessage({ type: 'getSettings' });
  const toggle = $('site-toggle');
  const siteLine = $('site-line');
  $('all-sites').checked = settings.mode === 'all';

  if (!origin) {
    siteLine.textContent = 'Passkeys only work on https sites.';
    toggle.hidden = true;
  } else {
    const host = new URL(origin).host;
    if (settings.mode === 'all') {
      siteLine.textContent = `Active on ${host} (running on all sites).`;
      toggle.hidden = true;
    } else {
      const enabled = settings.sites.some((o) => siteKey(o) === siteKey(origin));
      siteLine.textContent = enabled ? `Active on ${host}.` : `Not active on ${host}. The site cannot see this extension.`;
      toggle.hidden = false;
      toggle.textContent = enabled ? `Turn off for ${host}` : `Turn on for ${host}`;
      toggle.onclick = async () => {
        toggle.disabled = true;
        try {
          await browser.runtime.sendMessage({ type: 'setSiteEnabled', origin, enabled: !enabled });
          await reloadAndClose(tab.id);
        } catch (e) {
          siteLine.textContent = `Could not change the setting: ${e && e.message}`;
          toggle.disabled = false;
        }
      };
    }
  }
  if (tab) await showFrames(tab, settings);
}

// -------------------------------------------------------------- frames

async function showFrames(tab, settings) {
  let frames = [];
  try {
    frames = await browser.webNavigation.getAllFrames({ tabId: tab.id }) || [];
  } catch (e) { /* not available for this tab */ }
  const origins = [...new Set(frames
    .filter((f) => f.frameId !== 0)
    .map((f) => supportedOrigin(f.url))
    .filter(Boolean))].sort();
  $('frames-section').hidden = origins.length === 0;
  const list = $('frames');
  list.replaceChildren();
  for (const origin of origins) {
    const allowed = settings.frameSites.some((o) => siteKey(o) === siteKey(origin));
    const li = document.createElement('li');
    const name = document.createElement('span');
    name.className = 'host';
    name.textContent = new URL(origin).host;
    const btn = document.createElement('button');
    btn.textContent = allowed ? 'Block' : 'Allow';
    btn.title = allowed
      ? `Stop passkey requests from frames of ${new URL(origin).host}`
      : `Allow passkey requests from frames of ${new URL(origin).host} (on any page that embeds it)`;
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        await browser.runtime.sendMessage({ type: 'setFrameAllowed', origin, allowed: !allowed });
        await reloadAndClose(tab.id);
      } catch (e) {
        btn.disabled = false;
      }
    };
    li.append(name, btn);
    list.appendChild(li);
  }
}

$('all-sites').addEventListener('change', async (e) => {
  await browser.runtime.sendMessage({ type: 'setMode', mode: e.target.checked ? 'all' : 'allowlist' });
  showSite();
});

showPending();
showSite();
