'use strict';
const $ = (id) => document.getElementById(id);
const status = $('status');

function setStatus(className, text) {
  status.replaceChildren();
  const line = document.createElement('span');
  line.className = className;
  line.textContent = text;
  status.appendChild(line);
}

browser.runtime.sendNativeMessage('phone_passkeys_host', { type: 'ping' }).then((reply) => {
  const bt = reply && reply.bluetooth;
  setStatus(bt ? 'ok' : 'bad',
    `Native host v${reply && reply.version ? reply.version : '?'} is installed. Bluetooth: ${bt ? 'available' : 'not available (needed to confirm the phone is nearby)'}.`);
  if (reply && reply.sandbox) {
    const sb = document.createElement('div');
    sb.className = reply.sandboxed ? 'ok' : 'bad';
    sb.textContent = `Sandbox: ${reply.sandbox}`;
    status.appendChild(sb);
  }
}).catch((err) => {
  setStatus('bad', `Native host not reachable (${err && err.message}). Run install.sh from the project folder and restart the browser.`);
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
  $('pending-rp').textContent = pending.rpId;
  $('pending-action').textContent = pending.cmd === 'create' ? 'create a passkey' : 'sign in with a passkey';
  $('pending-why').textContent = pending.reason === 'cooldown'
    ? '(It asked again right after a dialog was closed.)'
    : '(It asked without a click on the page.)';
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

async function showSite() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  const origin = tab && supportedOrigin(tab.url);
  const settings = await browser.runtime.sendMessage({ type: 'getSettings' });
  const toggle = $('site-toggle');
  const line = $('site-line');
  $('all-sites').checked = settings.mode === 'all';

  if (!origin) {
    line.textContent = 'Passkeys only work on https sites.';
    toggle.hidden = true;
    return;
  }
  const host = new URL(origin).host;
  if (settings.mode === 'all') {
    line.textContent = `Active on ${host} (running on all sites).`;
    toggle.hidden = true;
    return;
  }
  const enabled = settings.sites.includes(origin);
  line.textContent = enabled ? `Active on ${host}.` : `Not active on ${host}. The site cannot see this extension.`;
  toggle.hidden = false;
  toggle.textContent = enabled ? `Turn off for ${host}` : `Turn on for ${host}`;
  toggle.onclick = async () => {
    toggle.disabled = true;
    try {
      await browser.runtime.sendMessage({ type: 'setSiteEnabled', origin, enabled: !enabled });
      // The scripts only reach documents loaded after the change.
      await browser.tabs.reload(tab.id);
      window.close();
    } catch (e) {
      line.textContent = `Could not change the setting: ${e && e.message}`;
      toggle.disabled = false;
    }
  };
}

$('all-sites').addEventListener('change', async (e) => {
  await browser.runtime.sendMessage({ type: 'setMode', mode: e.target.checked ? 'all' : 'allowlist' });
  showSite();
});

showPending();
showSite();
