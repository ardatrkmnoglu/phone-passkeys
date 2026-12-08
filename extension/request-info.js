// Phone Passkeys - shared wording for "who is asking", used by the QR dialog
// and the toolbar popup. Everything here is rendered with textContent.
'use strict';

// eslint-disable-next-line no-unused-vars
const RequestInfo = (() => {
  function hostOf(origin) {
    try { return new URL(origin).host; } catch (e) { return String(origin || ''); }
  }

  // Fills `el` with the origin, the scheme dimmed and the host emphasised.
  function renderOrigin(el, origin) {
    el.replaceChildren();
    let scheme = '';
    let rest = String(origin || '');
    const m = /^([a-z][a-z0-9+.-]*:\/\/)(.*)$/i.exec(rest);
    if (m) { scheme = m[1]; rest = m[2]; }
    const s = document.createElement('span');
    s.className = 'scheme';
    s.textContent = scheme;
    const h = document.createElement('span');
    h.className = 'host';
    h.textContent = rest;
    el.append(s, h);
  }

  function action(info) {
    const rp = info.rpId || hostOf(info.origin);
    return info.cmd === 'create'
      ? `wants to create a new passkey for ${rp} on your phone.`
      : `wants you to sign in with your passkey for ${rp}.`;
  }

  function frameWarning(info) {
    if (!info.topOrigin) return '';
    return `This request comes from a frame embedded in ${hostOf(info.topOrigin)}, not from the page in the address bar.`;
  }

  function relatedWarning(info) {
    if (!info.relatedOrigin) return '';
    return `${hostOf(info.origin)} is asking for a passkey of a different site (${info.rpId}). `
      + `This only works if ${info.rpId} lists ${hostOf(info.origin)} as a related site; continue only if you expected this.`;
  }

  // Fills a block with the elements whose ids are given.
  function render(info, ids) {
    const $ = (id) => document.getElementById(id);
    renderOrigin($(ids.origin), info.origin);
    $(ids.action).textContent = action(info);
    for (const [id, text] of [[ids.frame, frameWarning(info)], [ids.related, relatedWarning(info)]]) {
      const el = $(id);
      el.textContent = text;
      el.hidden = !text;
    }
  }

  return { hostOf, renderOrigin, action, frameWarning, relatedWarning, render };
})();
