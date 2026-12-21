'use strict';

// ── Pure-JS SHA-256 / HMAC-SHA256 fallback ──────────────────────────────────
// Used only when `crypto.subtle` is unavailable (e.g. plain-HTTP LAN deployments).
const PureCrypto = (() => {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  function sha256(bytes) {
    let h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const bitLen = bytes.length * 8;
    const padded = bytes.slice();
    padded.push(0x80);
    while (padded.length % 64 !== 56) padded.push(0);
    for (let i = 7; i >= 0; i--) padded.push((bitLen / Math.pow(2, i * 8)) & 0xff);

    const w = new Array(64);
    for (let chunk = 0; chunk < padded.length; chunk += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = (padded[chunk + i * 4] << 24) | (padded[chunk + i * 4 + 1] << 16) |
               (padded[chunk + i * 4 + 2] << 8) | padded[chunk + i * 4 + 3];
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + K[i] + w[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h = [h[0] + a, h[1] + b, h[2] + c, h[3] + d, h[4] + e, h[5] + f, h[6] + g, h[7] + hh].map((x) => x | 0);
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[i * 4] = (h[i] >>> 24) & 0xff;
      out[i * 4 + 1] = (h[i] >>> 16) & 0xff;
      out[i * 4 + 2] = (h[i] >>> 8) & 0xff;
      out[i * 4 + 3] = h[i] & 0xff;
    }
    return out;
  }

  function hmacSha256(keyBytes, messageBytes) {
    const blockSize = 64;
    let key = keyBytes;
    if (key.length > blockSize) key = sha256(Array.from(key));
    const padded = new Uint8Array(blockSize);
    padded.set(key);
    const ipad = new Uint8Array(blockSize);
    const opad = new Uint8Array(blockSize);
    for (let i = 0; i < blockSize; i++) {
      ipad[i] = padded[i] ^ 0x36;
      opad[i] = padded[i] ^ 0x5c;
    }
    const inner = sha256(Array.from(ipad).concat(Array.from(messageBytes)));
    return sha256(Array.from(opad).concat(Array.from(inner)));
  }

  return { sha256, hmacSha256 };
})();

function toHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function textToBytes(str) {
  return new TextEncoder().encode(str);
}

async function hmacSign(secret, method, target, timestamp, body) {
  const message = `${method}\n${target}\n${timestamp}\n${body}`;
  const secretBytes = textToBytes(secret);
  const messageBytes = textToBytes(message);

  if (window.isSecureContext && window.crypto && window.crypto.subtle) {
    const key = await crypto.subtle.importKey(
      'raw', secretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
    );
    const signature = await crypto.subtle.sign('HMAC', key, messageBytes);
    return 'sha256=' + toHex(new Uint8Array(signature));
  }
  return 'sha256=' + toHex(PureCrypto.hmacSha256(secretBytes, messageBytes));
}

// ── Proxy-aware base paths ──────────────────────────────────────────────────
function normalizeBasePath(raw) {
  const trimmed = (raw || '').trim();
  if (!trimmed) return '';
  return '/' + trimmed.replace(/^\/+/, '').replace(/\/+$/, '');
}

function deriveRequestBase() {
  const path = window.location.pathname;
  const dir = path.slice(0, path.lastIndexOf('/') + 1) || '/';
  return dir.replace(/\/+$/, '');
}

const REQUEST_BASE = deriveRequestBase();

// ── Session & API client ────────────────────────────────────────────────────
const Session = {
  get apiKey() { return sessionStorage.getItem('sie_api_key') || ''; },
  get signingSecret() { return sessionStorage.getItem('sie_signing_secret') || ''; },
  get apiBaseOverride() { return sessionStorage.getItem('sie_api_base') || ''; },
  set(apiKey, signingSecret) {
    sessionStorage.setItem('sie_api_key', apiKey);
    sessionStorage.setItem('sie_signing_secret', signingSecret);
  },
  setApiBaseOverride(raw) {
    const normalized = normalizeBasePath(raw);
    if (normalized) sessionStorage.setItem('sie_api_base', normalized);
    else sessionStorage.removeItem('sie_api_base');
  },
  clear() {
    sessionStorage.removeItem('sie_api_key');
    sessionStorage.removeItem('sie_signing_secret');
  },
  isSet() { return !!this.apiKey && !!this.signingSecret; },
};

// Track last-used timestamp per unique signed request tuple so concurrent or interleaved
// identical requests never reuse a (key, timestamp, signature) inside ReplayGuard's window.
const _lastSigSecByKey = new Map();
let _serverClockOffsetSec = 0;

function syncServerClockOffset(response, force) {
  const dateHdr = response.headers.get('Date');
  if (!dateHdr) return false;
  const serverMs = Date.parse(dateHdr);
  if (Number.isNaN(serverMs)) return false;
  const serverSec = Math.floor(serverMs / 1000);
  const localSec = Math.floor(Date.now() / 1000);
  const delta = serverSec - localSec;
  if (force || Math.abs(delta - _serverClockOffsetSec) > 30) {
    _serverClockOffsetSec = Math.abs(delta) <= 5 ? 0 : delta;
    return true;
  }
  return false;
}

function nextRequestTimestamp(sigKey) {
  const baseSec = Math.floor(Date.now() / 1000) + _serverClockOffsetSec;
  if (_lastSigSecByKey.size > 256) {
    for (const [k, ts] of _lastSigSecByKey) {
      if (ts < baseSec - 600) _lastSigSecByKey.delete(k);
    }
    if (_lastSigSecByKey.size > 256) _lastSigSecByKey.clear();
  }
  const prev = _lastSigSecByKey.get(sigKey);
  let nowSec = baseSec;
  if (prev !== undefined && nowSec <= prev) {
    nowSec = Math.min(prev + 1, baseSec + 250);
  }
  _lastSigSecByKey.set(sigKey, nowSec);
  return nowSec;
}

async function apiCall(method, path, bodyObj, isRetry = false) {
  const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : '';
  const signTarget = `${Session.apiBaseOverride}${path}`;
  const fullSigKey = `${Session.apiKey}\n${method}\n${signTarget}\n${body}`;
  const nowSec = nextRequestTimestamp(fullSigKey);

  const timestamp = nowSec.toString();
  const signature = await hmacSign(Session.signingSecret, method, signTarget, timestamp, body);
  const requestUrl = `${REQUEST_BASE}${path}`.replace(/\/{2,}/g, '/');

  const response = await fetch(requestUrl, {
    method,
    headers: {
      'X-API-Key': Session.apiKey,
      'X-Timestamp': timestamp,
      'X-Signature-256': signature,
      'Content-Type': 'application/json',
    },
    body: bodyObj !== undefined ? body : undefined,
  });

  const clockAdjusted = syncServerClockOffset(response, false);
  if (response.status === 204) return null;

  const text = await response.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch (_) {
      if (response.ok) {
        throw new Error(`Invalid JSON response from server (HTTP ${response.status})`);
      }
    }
  }

  if (!response.ok) {
    const fallbackText = text ? text.replace(/\s+/g, ' ').trim().slice(0, 180) : '';
    const errMsg = (json && json.error) || fallbackText || `HTTP ${response.status}`;
    const isReplayError = errMsg.includes('already been used') || errMsg.includes('already used');
    const isTimestampError = errMsg.includes('timestamp');

    if (response.status === 401 && !isRetry && (isReplayError || isTimestampError)) {
      if (isReplayError) {
        await new Promise((r) => setTimeout(r, 1100));
        return apiCall(method, path, bodyObj, true);
      }
      _lastSigSecByKey.delete(fullSigKey);
      if (syncServerClockOffset(response, true) || clockAdjusted) {
        return apiCall(method, path, bodyObj, true);
      }
    }
    const err = new Error(errMsg);
    err.status = response.status;
    err.body = json;
    throw err;
  }
  return json;
}

// ── UI & Accessibility Helpers ──────────────────────────────────────────────
const el = (id) => document.getElementById(id);

function showError(id, message) {
  const box = el(id);
  if (!box) return;
  box.textContent = message;
  box.classList.remove('hidden');
}

function hideError(id) {
  el(id)?.classList.add('hidden');
}

function ensureToastContainer() {
  let container = el('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.className = 'toast-container';
    container.setAttribute('aria-live', 'polite');
    container.setAttribute('aria-atomic', 'false');
    document.body.appendChild(container);
  }
  return container;
}

function showToast(message, kind) {
  const container = ensureToastContainer();
  const variant = kind || 'error';
  const toast = document.createElement('div');
  toast.className = `toast toast-${variant}`;
  toast.setAttribute('role', variant === 'error' ? 'alert' : 'status');
  toast.textContent = message;
  container.appendChild(toast);

  let dismissed = false;
  const dismiss = () => {
    if (dismissed) return;
    dismissed = true;
    toast.classList.remove('visible');
    setTimeout(() => toast.remove(), 300);
  };
  toast.addEventListener('click', dismiss);
  requestAnimationFrame(() => toast.classList.add('visible'));
  setTimeout(dismiss, 4000);
}

async function copyToClipboard(text, triggerBtn) {
  if (!text) return;
  let copied = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch (_) {
      copied = false;
    }
  }
  if (!copied) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'sr-only-copy';
      document.body.appendChild(ta);
      ta.select();
      copied = document.execCommand('copy');
      ta.remove();
    } catch (_) {
      copied = false;
    }
  }
  if (copied) {
    if (triggerBtn) {
      if (!triggerBtn.dataset.copyLabel) triggerBtn.dataset.copyLabel = triggerBtn.textContent;
      const original = triggerBtn.dataset.copyLabel;
      triggerBtn.textContent = 'Copied!';
      setTimeout(() => {
        if (triggerBtn.isConnected) triggerBtn.textContent = original;
      }, 1500);
    } else {
      showToast('Copied to clipboard', 'success');
    }
  } else {
    showToast('Clipboard copy unavailable — select and copy manually', 'error');
  }
}

let lastFocusedBeforeModal = null;

function openModal(modalId, focusSelector) {
  const modal = el(modalId);
  if (!modal) return;
  const activeEl = document.activeElement;
  if (activeEl instanceof HTMLElement && !activeEl.closest('.modal-overlay')) {
    lastFocusedBeforeModal = activeEl;
  }
  modal.classList.remove('hidden');
  modal.setAttribute('aria-hidden', 'false');
  requestAnimationFrame(() => {
    const target = focusSelector
      ? modal.querySelector(focusSelector)
      : modal.querySelector('input:not([type="hidden"]):not(:disabled), select:not(:disabled), button:not(.btn-modal-close):not(:disabled)');
    target?.focus();
  });
}

function closeModal(modalId) {
  const modal = el(modalId);
  if (!modal || modal.classList.contains('hidden')) return;
  modal.classList.add('hidden');
  modal.setAttribute('aria-hidden', 'true');
  const openAny = document.querySelector('.modal-overlay:not(.hidden)');
  if (!openAny && lastFocusedBeforeModal && lastFocusedBeforeModal.isConnected) {
    lastFocusedBeforeModal.focus();
    lastFocusedBeforeModal = null;
  }
}

// ── Auth & Identity ─────────────────────────────────────────────────────────
let me = null;
const endpointsById = new Map();
const keysById = new Map();
const grantsCache = new Map(); // keyId -> { ok: boolean, grants: Array, error?: string }

async function tryLogin(apiKey, signingSecret) {
  const submitBtn = el('login-submit-btn');
  if (submitBtn) submitBtn.disabled = true;
  Session.set(apiKey, signingSecret);
  try {
    const identity = await apiCall('GET', '/api/auth/me');
    me = identity;
    await Promise.all([
      loadEndpoints(),
      me.is_master ? loadKeys() : Promise.resolve(),
      me.is_master ? loadSettings() : Promise.resolve(),
      me.is_master ? loadAuditLogs() : Promise.resolve(),
    ]);
    renderIdentity();
    const isMaster = Boolean(me.is_master);
    el('keys-tab-btn').classList.toggle('hidden', !isMaster);
    el('settings-tab-btn').classList.toggle('hidden', !isMaster);
    el('audit-tab-btn').classList.toggle('hidden', !isMaster);

    el('login-screen').classList.add('hidden');
    el('login-screen').setAttribute('aria-hidden', 'true');
    el('dashboard').classList.remove('hidden');
    el('dashboard').setAttribute('aria-hidden', 'false');
    el('header-actions').classList.remove('hidden');
    hideError('login-error');
    el('login-api-key').value = '';
    el('login-signing-secret').value = '';
  } catch (e) {
    Session.clear();
    me = null;
    el('dashboard').classList.add('hidden');
    el('dashboard').setAttribute('aria-hidden', 'true');
    el('header-actions').classList.add('hidden');
    el('login-screen').classList.remove('hidden');
    el('login-screen').setAttribute('aria-hidden', 'false');
    showError('login-error', 'Authentication failed: ' + e.message);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
}

function renderIdentity() {
  const badge = el('current-key-tier') || el('identity-badge');
  if (!badge || !me) return;
  const tier = rbacTier(me);
  badge.className = `identity-pill identity-pill-${tier.toLowerCase()}`;
  const dot = document.createElement('span');
  dot.className = 'identity-pill-dot';
  const label = document.createElement('span');
  label.textContent = tier.toUpperCase();
  const children = [dot, label];
  if (me.name) {
    const nameEl = document.createElement('span');
    nameEl.className = 'identity-pill-name';
    nameEl.textContent = me.name;
    children.push(nameEl);
  }
  badge.replaceChildren(...children);
  const scopes = globalScopes(me);
  badge.title = scopes.length ? `${tier} — ${scopes.join(', ')}` : `${tier} — no global rights`;
}

function rbacTier(key) {
  if (key.is_master) return 'Master';
  return key.can_manage_keys ? 'Parent' : 'Daughter';
}

function globalScopes(key) {
  return [key.can_manage_keys && 'can_manage_keys'].filter(Boolean);
}

async function refreshActiveTab() {
  const active = document.querySelector('.tab-panel.active');
  if (!active) return;
  const tab = active.id.replace('tab-', '');
  try {
    if (tab === 'endpoints') await loadEndpoints();
    else if (tab === 'keys' && me && me.is_master) await loadKeys();
    else if (tab === 'settings' && me && me.is_master) await loadSettings();
    else if (tab === 'audit' && me && me.is_master) await loadAuditLogs();
  } catch (e) {
    showToast(e.message || 'Refresh failed', 'error');
  }
}

function activateTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((b) => {
    b.classList.remove('active');
    b.setAttribute('aria-selected', 'false');
  });
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));

  const btn = document.querySelector(`.tab-btn[data-tab="${tabName}"]`);
  if (!btn) return;
  btn.classList.add('active');
  btn.setAttribute('aria-selected', 'true');
  el(`tab-${tabName}`)?.classList.add('active');
}

function logout() {
  Session.clear();
  me = null;
  currentEditingKey = null;
  selectedKeyIds.clear();
  endpointsById.clear();
  keysById.clear();
  grantsCache.clear();
  auditOffset = 0;
  auditHasMore = false;

  ['create-key-modal', 'secret-reveal-modal', 'create-endpoint-modal', 'edit-endpoint-modal', 'reassign-dialog'].forEach(closeModal);
  el('endpoints-body').innerHTML = '';
  el('keys-body').innerHTML = '';
  el('settings-grid').innerHTML = '<div class="text-muted text-sm">Loading system configuration...</div>';
  el('audit-body').innerHTML = '';
  el('minted-api-key').textContent = '';
  el('minted-signing-secret').textContent = '';
  el('login-api-key').value = '';
  el('login-signing-secret').value = '';
  hideError('login-error');

  el('dashboard').classList.add('hidden');
  el('dashboard').setAttribute('aria-hidden', 'true');
  el('header-actions').classList.add('hidden');
  el('keys-tab-btn').classList.add('hidden');
  el('settings-tab-btn').classList.add('hidden');
  el('audit-tab-btn').classList.add('hidden');
  activateTab('endpoints');
  el('login-screen').classList.remove('hidden');
  el('login-screen').setAttribute('aria-hidden', 'false');
  el('login-api-key')?.focus();
}

// ── Endpoints ────────────────────────────────────────────────────────────────
async function loadEndpoints() {
  const endpoints = await apiCall('GET', '/api/endpoints');
  endpointsById.clear();
  const tbody = el('endpoints-body');
  if (endpoints.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="table-empty">No endpoints yet — click + New Endpoint above to create one.</td></tr>';
    return;
  }

  const rows = [];
  for (const ep of endpoints) {
    endpointsById.set(ep.id, ep);
    const feedUrl = window.location.origin + REQUEST_BASE + ep.feed_path;
    const filters = [ep.filter_rfc1918 && 'RFC1918', ep.filter_bogons && 'Bogons', ep.filter_loopback && 'Loopback']
      .filter(Boolean)
      .join(', ') || '—';
    rows.push(`
      <tr>
        <td class="name-cell">
          <span class="cell-line" title="${escapeHtml(ep.name)}">${escapeHtml(ep.name)}</span>
          <div class="cell-line text-muted text-sm" title="${escapeHtml(ep.vault_groups)}">${escapeHtml(ep.vault_groups)}</div>
        </td>
        <td class="font-mono" title="${escapeHtml(feedUrl)}">${escapeHtml(feedUrl)}</td>
        <td>${ep.ttl_seconds}s</td>
        <td>${formatMaxAge(ep.max_age_seconds)}</td>
        <td title="${escapeHtml(filters)}">${escapeHtml(filters)}</td>
        <td class="font-mono text-sm" title="${ep.bound_ips ? escapeHtml(ep.bound_ips) : ''}">${ep.bound_ips ? escapeHtml(ep.bound_ips) : '<span class="text-muted">Unrestricted</span>'}</td>
        <td class="text-sm" title="${ep.last_synced_at ? escapeHtml(ep.last_synced_at) : ''}">${ep.last_synced_at ? escapeHtml(formatTimestamp(ep.last_synced_at)) : '<span class="text-muted">never</span>'}</td>
        <td class="row-actions">
          <div class="row-actions-group">
            <button type="button" class="btn btn-secondary btn-sm" data-edit-endpoint="${escapeHtml(ep.id)}">Edit</button>
            <button type="button" class="btn btn-secondary btn-sm" data-copy="${escapeHtml(feedUrl)}">Copy URL</button>
            <button type="button" class="btn btn-danger btn-sm" data-delete-endpoint="${escapeHtml(ep.id)}">Delete</button>
          </div>
        </td>
      </tr>`);
  }
  tbody.innerHTML = rows.join('');
}

const _pickerGenerations = new Map();
const _pickerPromises = new Map();

async function loadGroupPicker(listElId, hintElId, errorElId, selectedRaw, submitBtnId) {
  const list = el(listElId);
  const hintEl = el(hintElId);
  const submitBtn = submitBtnId ? el(submitBtnId) : null;
  const gen = (_pickerGenerations.get(listElId) || 0) + 1;
  _pickerGenerations.set(listElId, gen);

  const selected = new Set((selectedRaw || '').split(',').map((s) => s.trim()).filter(Boolean));
  list.dataset.loaded = 'false';
  list.innerHTML = '<span class="text-muted text-sm">Loading…</span>';
  hintEl.textContent = '';
  hideError(errorElId);
  if (submitBtn) submitBtn.disabled = true;

  const task = (async () => {
    let groups;
    try {
      groups = me.is_master
        ? await apiCall('GET', '/api/vault-groups')
        : (await apiCall('GET', `/api/keys/${me.id}/groups`)).map((g) => ({ id: g.vault_group_id, name: g.vault_group_name }));
    } catch (e) {
      if (_pickerGenerations.get(listElId) !== gen) return false;
      list.innerHTML = '';
      list.dataset.loaded = 'false';
      showError(errorElId, e.message);
      return false;
    }

    if (_pickerGenerations.get(listElId) !== gen) return false;
    list.dataset.loaded = 'true';

    if (groups.length === 0) {
      list.innerHTML = '';
      hintEl.textContent = me.is_master
        ? 'Vault has no groups.'
        : 'You have not been granted read access to any Vault group yet — ask the Master.';
      return true;
    }

    list.innerHTML = groups
      .map((g) => `
        <label class="checkbox-container">
          <input type="checkbox" value="${escapeHtml(g.name)}" ${selected.has(g.name) ? 'checked' : ''} />
          <span>${escapeHtml(g.name)} <span class="text-muted text-sm">(${escapeHtml(g.id)})</span></span>
        </label>`)
      .join('');
    return true;
  })().finally(() => {
    if (_pickerGenerations.get(listElId) === gen && submitBtn) {
      submitBtn.disabled = false;
    }
  });

  _pickerPromises.set(listElId, task);
  return task;
}

function readGroupPicker(listElId) {
  return Array.from(document.querySelectorAll(`#${listElId} input[type="checkbox"]:checked`))
    .map((cb) => cb.value)
    .join(',');
}

function parseOptionalInt(raw, defaultValue) {
  const trimmed = String(raw || '').trim();
  if (trimmed === '') return defaultValue;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isNaN(parsed) ? defaultValue : parsed;
}

const ENDPOINT_MODALS = {
  create: {
    modalId: 'create-endpoint-modal',
    formId: 'endpoint-form',
    errorId: 'endpoint-error',
    submitId: 'create-endpoint-submit',
    groupsListId: 'ep-groups-list',
    groupsHintId: 'ep-groups-hint',
    groupsErrorId: 'ep-groups-error',
    nameId: 'ep-name',
    descriptionId: 'ep-description',
    ttlId: 'ep-ttl',
    maxAgeId: 'ep-max-age',
    boundIpsId: 'ep-bound-ips',
    rfc1918Id: 'ep-filter-rfc1918',
    bogonsId: 'ep-filter-bogons',
    loopbackId: 'ep-filter-loopback',
  },
  edit: {
    modalId: 'edit-endpoint-modal',
    formId: 'edit-endpoint-form',
    errorId: 'edit-endpoint-error',
    submitId: 'edit-endpoint-submit',
    groupsListId: 'edit-ep-groups-list',
    groupsHintId: 'edit-ep-groups-hint',
    groupsErrorId: 'edit-ep-groups-error',
    nameId: 'edit-ep-name',
    descriptionId: 'edit-ep-description',
    ttlId: 'edit-ep-ttl',
    maxAgeId: 'edit-ep-max-age',
    boundIpsId: 'edit-ep-bound-ips',
    rfc1918Id: 'edit-ep-filter-rfc1918',
    bogonsId: 'edit-ep-filter-bogons',
    loopbackId: 'edit-ep-filter-loopback',
  },
};

async function openEndpointModal(mode, target) {
  const cfg = ENDPOINT_MODALS[mode];
  hideError(cfg.errorId);
  if (mode === 'edit' && target) {
    el('edit-ep-id').value = target.id;
    el(cfg.nameId).value = target.name;
    el(cfg.descriptionId).value = target.description || '';
    el(cfg.ttlId).value = target.ttl_seconds;
    el(cfg.maxAgeId).value = target.max_age_seconds;
    el(cfg.boundIpsId).value = target.bound_ips || '';
    el(cfg.rfc1918Id).checked = target.filter_rfc1918;
    el(cfg.bogonsId).checked = target.filter_bogons;
    el(cfg.loopbackId).checked = target.filter_loopback;
  }
  const pickerPromise = loadGroupPicker(
    cfg.groupsListId,
    cfg.groupsHintId,
    cfg.groupsErrorId,
    target ? target.vault_groups : '',
    cfg.submitId
  );
  openModal(cfg.modalId, `#${cfg.nameId}`);
  await pickerPromise;
}

function closeCreateEndpointModal() {
  closeModal('create-endpoint-modal');
}

function closeEditEndpointModal() {
  closeModal('edit-endpoint-modal');
}

async function submitEndpointForm(mode, event) {
  event.preventDefault();
  const cfg = ENDPOINT_MODALS[mode];
  hideError(cfg.errorId);

  const pendingPicker = _pickerPromises.get(cfg.groupsListId);
  if (pendingPicker) await pendingPicker;

  const groupsLoaded = el(cfg.groupsListId)?.dataset.loaded === 'true';
  if (mode === 'create' && !groupsLoaded) {
    showError(cfg.errorId, 'Wait for Vault groups to finish loading before creating an endpoint.');
    return;
  }

  const isEdit = mode === 'edit';
  const payload = {
    name: el(cfg.nameId).value,
    description: isEdit ? el(cfg.descriptionId).value : (el(cfg.descriptionId).value || null),
    ttl_seconds: parseOptionalInt(el(cfg.ttlId).value, 3600),
    max_age_seconds: parseOptionalInt(el(cfg.maxAgeId).value, 0),
    bound_ips: isEdit ? el(cfg.boundIpsId).value : (el(cfg.boundIpsId).value || null),
    filter_rfc1918: el(cfg.rfc1918Id).checked,
    filter_bogons: el(cfg.bogonsId).checked,
    filter_loopback: el(cfg.loopbackId).checked,
  };
  if (groupsLoaded) {
    payload.vault_groups = readGroupPicker(cfg.groupsListId);
  }

  try {
    if (isEdit) {
      const id = el('edit-ep-id').value;
      await apiCall('PUT', `/api/endpoints/${id}`, payload);
      closeEditEndpointModal();
      showToast('Endpoint updated', 'success');
    } else {
      await apiCall('POST', '/api/endpoints', payload);
      event.target.reset();
      closeCreateEndpointModal();
      showToast('Endpoint created', 'success');
    }
    await loadEndpoints();
  } catch (e) {
    showError(cfg.errorId, e.message);
  }
}

// ── Keys (Master only) ──────────────────────────────────────────────────────
const selectedKeyIds = new Set();

function updateKeySelectionControls() {
  const selectAllEl = el('select-all-keys');
  const deleteBtn = el('delete-selected-keys');
  if (!selectAllEl || !deleteBtn) return;

  const boxes = Array.from(document.querySelectorAll('#keys-body .row-select'));
  const checkedCount = boxes.filter((cb) => cb.checked).length;
  selectAllEl.checked = boxes.length > 0 && checkedCount === boxes.length;
  selectAllEl.indeterminate = checkedCount > 0 && checkedCount < boxes.length;

  const nothingSelected = selectedKeyIds.size === 0;
  deleteBtn.closest('.batch-actions')?.classList.toggle('hidden', nothingSelected);
  deleteBtn.disabled = nothingSelected;
  deleteBtn.textContent = nothingSelected ? 'Delete Selected' : `Delete Selected (${selectedKeyIds.size})`;
}

async function mapWithConcurrency(items, limit, worker) {
  const queue = items.slice();
  const runners = Array.from({ length: Math.min(limit, queue.length) }, async () => {
    while (queue.length > 0) {
      const item = queue.shift();
      await worker(item);
    }
  });
  await Promise.all(runners);
}

function renderKeysTable(keys) {
  const tbody = el('keys-body');
  if (keys.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No keys visible.</td></tr>';
    updateKeySelectionControls();
    return;
  }

  const rows = [];
  for (const k of keys) {
    const tier = rbacTier(k);
    const tierModifier = k.is_master ? ' badge-master' : k.can_manage_keys ? ' badge-parent' : '';
    const scopes = [k.is_master && 'Master', k.can_manage_keys && 'can_manage_keys']
      .filter(Boolean)
      .map((s) => `<span class="badge badge-scope${s === 'Master' ? ' badge-scope-master' : ''}">${escapeHtml(s)}</span>`)
      .join('');

    let groupBadges;
    if (k.is_master) {
      groupBadges = '<div class="scope-badges"><span class="badge badge-scope" title="Master keys may read all Vault groups for /feed/v1/* feeds">all groups</span></div>';
    } else {
      const entry = grantsCache.get(k.id);
      if (entry && !entry.ok) {
        groupBadges = `<span class="text-danger text-sm" title="${escapeHtml(entry.error || 'Failed to load Vault groups')}">failed to load</span>`;
      } else {
        const grants = entry ? entry.grants : [];
        const raw = grants
          .map((g) => `<span class="badge badge-scope" title="Read-only Vault group scope for /feed/v1/* feeds">${escapeHtml(g.vault_group_name)}</span>`)
          .join('');
        groupBadges = raw ? `<div class="scope-badges">${raw}</div>` : '<span class="text-muted text-sm">none</span>';
      }
    }

    const actions = k.is_master
      ? me?.is_master
        ? `<button type="button" class="btn btn-sm" data-edit-key="${escapeHtml(k.id)}">Edit Bound IPs</button>`
        : ''
      : `<button type="button" class="btn btn-sm" data-edit-key="${escapeHtml(k.id)}">Edit</button>
         <button type="button" class="btn btn-sm" data-rotate-key="${escapeHtml(k.id)}">Rotate Key</button>
         <button type="button" class="btn btn-sm" data-rotate-secret="${escapeHtml(k.id)}">Rotate Secret</button>
         <button type="button" class="btn btn-sm btn-danger" data-delete-key="${escapeHtml(k.id)}">Delete</button>`;

    const checkedAttr = selectedKeyIds.has(k.id) ? ' checked' : '';
    rows.push(`
      <tr>
        <td>${k.is_master ? '' : `<input type="checkbox" class="row-select" data-id="${escapeHtml(k.id)}" aria-label="Select key ${escapeHtml(k.name)}"${checkedAttr} />`}</td>
        <td>${escapeHtml(k.name)}</td>
        <td class="font-mono">${escapeHtml(k.prefix)}</td>
        <td><span class="badge badge-tier${tierModifier}">${escapeHtml(tier)}</span></td>
        <td>${scopes ? `<div class="scope-badges">${scopes}</div>` : '<span class="text-muted text-sm">none</span>'}</td>
        <td>${groupBadges}</td>
        <td class="font-mono text-sm">${escapeHtml(k.bound_ips || 'any')}</td>
        <td class="row-actions">${actions ? `<div class="row-actions-group">${actions}</div>` : ''}</td>
      </tr>`);
  }
  tbody.innerHTML = rows.join('');
  updateKeySelectionControls();
}

async function loadKeys() {
  const keys = await apiCall('GET', '/api/keys');
  keysById.clear();
  for (const k of keys) keysById.set(k.id, k);

  for (const id of [...selectedKeyIds]) {
    if (!keysById.has(id)) selectedKeyIds.delete(id);
  }
  for (const id of [...grantsCache.keys()]) {
    if (!keysById.has(id)) grantsCache.delete(id);
  }

  const keysNeedingFetch = [];
  for (const k of keys) {
    if (k.is_master) continue;
    if (Array.isArray(k.groups)) {
      grantsCache.set(k.id, { ok: true, grants: k.groups });
    } else {
      keysNeedingFetch.push(k);
    }
  }

  let groupFetchErrors = 0;
  await mapWithConcurrency(keysNeedingFetch, 5, async (k) => {
    try {
      const grants = await apiCall('GET', `/api/keys/${k.id}/groups`);
      grantsCache.set(k.id, { ok: true, grants });
    } catch (e) {
      groupFetchErrors += 1;
      grantsCache.set(k.id, { ok: false, grants: [], error: e.message });
    }
  });

  if (groupFetchErrors > 0) {
    showToast(`Failed to load Vault group grants for ${groupFetchErrors} key(s)`, 'error');
  }
  renderKeysTable(keys);
}

async function batchDeleteKeys() {
  const count = selectedKeyIds.size;
  if (count === 0) return;
  if (!confirm(`Delete ${count} selected key${count === 1 ? '' : 's'}? This immediately revokes their access and cannot be undone.`)) {
    return;
  }

  const ids = [...selectedKeyIds];
  const results = await Promise.allSettled(ids.map((id) => apiCall('DELETE', `/api/keys/${id}`)));
  const failed = results.filter((r) => r.status === 'rejected').length;
  selectedKeyIds.clear();

  showToast(
    failed === 0
      ? `${count} key${count === 1 ? '' : 's'} deleted`
      : `${count - failed} of ${count} deleted; ${failed} failed (still owns endpoints? delete it individually to reassign them)`,
    failed === 0 ? 'success' : 'error'
  );
  await loadKeys();
  await loadEndpoints();
}

async function deleteKey(keyId) {
  try {
    await apiCall('DELETE', `/api/keys/${keyId}`);
    showToast('API key deleted', 'success');
    await loadKeys();
    await loadEndpoints();
  } catch (e) {
    if (e.status === 409 && e.body && Array.isArray(e.body.owned_endpoints)) {
      openReassignDialog(keyId, e.body.owned_endpoints, Array.from(keysById.values()));
    } else {
      showToast(e.message, 'error');
    }
  }
}

function closeReassignDialog() {
  closeModal('reassign-dialog');
}

function openReassignDialog(keyId, ownedEndpoints, allKeys) {
  el('reassign-summary').textContent =
    `This key still owns ${ownedEndpoints.length} endpoint(s). Choose another key to take ownership, ` +
    'or cancel and reassign/delete them individually first.';

  el('reassign-endpoint-list').innerHTML =
    ownedEndpoints.map((ep) => `<li>${escapeHtml(ep.name)}</li>`).join('');

  const select = el('reassign-target');
  const candidates = allKeys.filter((k) => k.id !== keyId);
  select.innerHTML = candidates
    .map((k) => `<option value="${escapeHtml(k.id)}">${escapeHtml(k.name)}${k.is_master ? ' (Master)' : ''}</option>`)
    .join('');

  hideError('reassign-error');

  el('reassign-cancel-btn').onclick = () => closeReassignDialog();
  el('reassign-modal-close').onclick = () => closeReassignDialog();
  el('reassign-confirm-btn').onclick = async () => {
    hideError('reassign-error');
    if (!select.value) {
      showError('reassign-error', 'No other key exists to receive these endpoints.');
      return;
    }
    try {
      await apiCall('DELETE', `/api/keys/${keyId}?reassign_to=${encodeURIComponent(select.value)}`);
      closeReassignDialog();
      showToast('Endpoints reassigned and API key deleted', 'success');
      await loadKeys();
      await loadEndpoints();
    } catch (e) {
      showError('reassign-error', e.message);
    }
  };

  openModal('reassign-dialog', '#reassign-target');
}

function showMintedKey(minted) {
  const apiKeyRow = el('minted-api-key-row');
  if (minted.api_key) {
    apiKeyRow.classList.remove('hidden');
    el('minted-api-key').textContent = minted.api_key;
    el('secret-reveal-title').textContent = 'API Key Created';
  } else {
    apiKeyRow.classList.add('hidden');
    el('secret-reveal-title').textContent = 'Signing Secret Rotated';
  }
  el('minted-signing-secret').textContent = minted.signing_secret;
  el('minted-key-box').classList.remove('hidden');
  openModal('secret-reveal-modal', minted.api_key ? '#btn-copy-minted-key' : '#btn-copy-minted-secret');
}

async function rotateKey(id) {
  if (!confirm("Rotate this key's plaintext credential? Both the API key and its signing secret change — the previous credentials stop working immediately.")) {
    return;
  }
  try {
    const minted = await apiCall('POST', `/api/keys/${id}/rotate`);
    await loadKeys();
    showMintedKey(minted);
  } catch (err) {
    showToast('Rotation failed: ' + err.message, 'error');
  }
}

async function rotateSecret(id) {
  if (!confirm("Rotate this key's signing secret? The API key and its permissions stay the same, but the current signing secret stops working immediately.")) {
    return;
  }
  try {
    const rotated = await apiCall('POST', `/api/keys/${id}/rotate-secret`);
    await loadKeys();
    showMintedKey({ signing_secret: rotated.signing_secret });
  } catch (err) {
    showToast('Rotation failed: ' + err.message, 'error');
  }
}

let currentEditingKey = null;
let _keyGroupsGeneration = 0;
let _activeGroupPermissionMap = new Map();

function closeKeyModal() {
  closeModal('create-key-modal');
  el('key-form')?.reset();
  hideError('key-error');
  hideError('kf-groups-error');
  currentEditingKey = null;
}

function showKeyForm(existing) {
  currentEditingKey = existing || null;
  const isEditingMaster = Boolean(existing?.is_master);
  const modalTitle = el('create-key-modal-title');
  const modalSubtitle = el('create-key-modal-subtitle');
  const nameInput = el('kf-name');
  const boundIpsInput = el('kf-bound-ips');
  const submitBtn = el('kf-submit-btn');
  const scopesGrid = el('kf-scopes-grid');
  const scopesNote = el('kf-scopes-note');
  const groupsSection = el('kf-groups-section');

  hideError('key-error');
  hideError('kf-groups-error');

  if (modalTitle) modalTitle.textContent = existing ? `Edit Key: ${existing.name}` : 'Create API Key';
  if (modalSubtitle) {
    modalSubtitle.textContent = existing
      ? 'Update network bindings, permissions, or Vault group access for this key.'
      : 'Issue a new API key with specific network bindings and global scopes.';
  }
  if (submitBtn) submitBtn.textContent = existing ? 'Save Changes' : 'Create Key';
  if (nameInput) {
    nameInput.value = existing?.name || '';
    nameInput.disabled = isEditingMaster;
  }
  if (boundIpsInput) {
    boundIpsInput.value = existing?.bound_ips || '';
  }

  if (me?.is_master && !isEditingMaster) {
    if (scopesGrid) {
      scopesGrid.classList.remove('hidden');
      const kfManageKeys = el('kf-can-manage-keys');
      if (kfManageKeys) kfManageKeys.checked = Boolean(existing?.can_manage_keys);
    }
    if (scopesNote) scopesNote.classList.add('hidden');
  } else {
    if (scopesGrid) scopesGrid.classList.add('hidden');
    if (scopesNote) {
      scopesNote.classList.remove('hidden');
      scopesNote.textContent = isEditingMaster
        ? 'Master key permissions are immutable; only bound_ips may be updated.'
        : 'Only the Master key may grant global scopes (R4). Keys you create are Daughter keys.';
    }
  }

  if (existing && !isEditingMaster) {
    groupsSection?.classList.remove('hidden');
    loadKeyGroupAccess(existing);
  } else {
    groupsSection?.classList.add('hidden');
  }

  openModal('create-key-modal', isEditingMaster ? '#kf-bound-ips' : '#kf-name');
}

async function loadKeyGroupAccess(target) {
  const section = el('kf-groups-section');
  if (target.is_master) {
    section.classList.add('hidden');
    return;
  }
  section.classList.remove('hidden');
  const list = el('kf-groups-list');
  const gen = ++_keyGroupsGeneration;
  list.innerHTML = '<span class="text-muted text-sm">Loading…</span>';
  hideError('kf-groups-error');

  let allGroups;
  let grants;
  try {
    [allGroups, grants] = await Promise.all([
      apiCall('GET', '/api/vault-groups'),
      apiCall('GET', `/api/keys/${target.id}/groups`),
    ]);
  } catch (e) {
    if (_keyGroupsGeneration !== gen) return;
    list.innerHTML = '';
    showError('kf-groups-error', e.message);
    return;
  }

  if (_keyGroupsGeneration !== gen) return;
  grantsCache.set(target.id, { ok: true, grants });
  _activeGroupPermissionMap = new Map(grants.map((g) => [g.vault_group_id, g.id]));

  if (allGroups.length === 0) {
    list.innerHTML = '<span class="text-muted text-sm">Vault has no groups.</span>';
    return;
  }

  list.innerHTML = allGroups
    .map((g) => `
      <label class="checkbox-container">
        <input type="checkbox" data-group-id="${escapeHtml(g.id)}" data-group-name="${escapeHtml(g.name)}" ${_activeGroupPermissionMap.has(g.id) ? 'checked' : ''} />
        <span>${escapeHtml(g.name)} <span class="text-muted text-sm font-mono">(${escapeHtml(g.id)})</span></span>
      </label>`)
    .join('');
}

async function handleKeyGroupToggle(cb) {
  const target = currentEditingKey;
  if (!target || target.is_master) return;

  const groupId = cb.dataset.groupId;
  const groupName = cb.dataset.groupName;
  cb.disabled = true;
  hideError('kf-groups-error');

  try {
    if (cb.checked) {
      const grant = await apiCall('POST', `/api/keys/${target.id}/groups`, { vault_group_id: groupId });
      _activeGroupPermissionMap.set(groupId, grant.id);
      const cached = grantsCache.get(target.id) || { ok: true, grants: [] };
      const updatedGrants = cached.grants.filter((g) => g.vault_group_id !== groupId).concat([grant]);
      grantsCache.set(target.id, { ok: true, grants: updatedGrants });
      showToast(`Granted read access to ${groupName}`, 'success');
    } else {
      const permissionId = _activeGroupPermissionMap.get(groupId);
      if (!permissionId) throw new Error('Missing grant permission id; reopen modal and retry');
      await apiCall('DELETE', `/api/keys/${target.id}/groups/${permissionId}`);
      _activeGroupPermissionMap.delete(groupId);
      const cached = grantsCache.get(target.id) || { ok: true, grants: [] };
      grantsCache.set(target.id, {
        ok: true,
        grants: cached.grants.filter((g) => g.vault_group_id !== groupId),
      });
      showToast(`Revoked read access to ${groupName}`, 'success');
    }
    renderKeysTable(Array.from(keysById.values()));
  } catch (e) {
    cb.checked = !cb.checked;
    showError('kf-groups-error', e.message);
  } finally {
    cb.disabled = false;
  }
}

// ── System Settings (Master only) ───────────────────────────────────────────
async function loadSettings() {
  if (!me?.is_master) return;
  const grid = el('settings-grid');
  try {
    const s = await apiCall('GET', '/api/settings');
    renderSettings(s);
  } catch (e) {
    if (grid) {
      grid.innerHTML = `<div class="message error">${escapeHtml(e.message || 'Failed to load settings')}</div>`;
    }
    showToast('Failed to load settings: ' + e.message, 'error');
  }
}

function renderSettings(s) {
  const grid = el('settings-grid');
  if (!grid || !s) return;
  const item = (label, value) => `
    <div class="kv-item">
      <span class="kv-key">${escapeHtml(label)}</span>
      <span class="kv-value">${value}</span>
    </div>
  `;
  const trustedProxiesDisplay = (s.trusted_proxies && s.trusted_proxies.length > 0)
    ? `<div class="tag-list">${s.trusted_proxies.map((p) => `<span class="badge badge-scope font-mono">${escapeHtml(p)}</span>`).join('')}</div>`
    : '<span class="text-muted">None configured</span>';

  grid.innerHTML = [
    item('Trusted Proxies', trustedProxiesDisplay),
    item('Secrets at rest', s.encryption_enabled
      ? '<span class="badge badge-success">encrypted</span>'
      : '<span class="badge badge-timeout">unencrypted</span>'),
    item('Vault Base URL', s.vault_base_url ? `<span class="font-mono">${escapeHtml(s.vault_base_url)}</span>` : '<span class="text-muted">None (standalone)</span>'),
    item('Signature Max Age', `${s.signature_max_age_seconds}s`),
    item('Public Endpoints', s.endpoint_count),
    item('Active API keys', s.api_key_count),
    item('Audit logs retained', s.audit_log_count),
  ].join('');
}

// ── Audit Logs (Master only) ────────────────────────────────────────────────
const AUDIT_PAGE_SIZE = 50;
let auditOffset = 0;
let auditHasMore = false;

function updateAuditPaginationUI() {
  el('audit-btn-prev').disabled = auditOffset === 0;
  el('audit-btn-next').disabled = !auditHasMore;
  el('audit-page-indicator').textContent = `Page ${Math.floor(auditOffset / AUDIT_PAGE_SIZE) + 1}`;
}

async function triggerAuditSearch() {
  auditOffset = 0;
  await loadAuditLogs();
}

async function clearAuditFilters() {
  ['audit-action-filter', 'audit-ip-filter', 'audit-key-filter', 'audit-since-filter', 'audit-until-filter'].forEach((id) => {
    const input = el(id);
    if (input) input.value = '';
  });
  await triggerAuditSearch();
}

async function loadAuditLogs() {
  hideError('audit-error');
  try {
    const action = el('audit-action-filter')?.value.trim();
    const clientIp = el('audit-ip-filter')?.value.trim();
    const apiKey = el('audit-key-filter')?.value.trim();
    const since = el('audit-since-filter')?.value;
    const until = el('audit-until-filter')?.value;

    const params = new URLSearchParams({ limit: String(AUDIT_PAGE_SIZE), offset: String(auditOffset) });
    if (action) params.set('action', action);
    if (clientIp) params.set('client_ip', clientIp);
    if (apiKey) params.set('api_key', apiKey);
    if (since) {
      const d = new Date(since);
      if (!Number.isNaN(d.getTime())) params.set('since', d.toISOString());
    }
    if (until) {
      const d = new Date(until);
      if (!Number.isNaN(d.getTime())) {
        // datetime-local omits seconds unless step="1"; extend minute-level selection to :59.999
        // so inclusive `until <=` covers the full chosen minute.
        if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(until)) {
          d.setSeconds(59, 999);
        } else {
          d.setMilliseconds(999);
        }
        params.set('until', d.toISOString());
      }
    }

    const logs = await apiCall('GET', `/api/audit-logs?${params.toString()}`);
    auditHasMore = logs.length === AUDIT_PAGE_SIZE;
    updateAuditPaginationUI();

    const tbody = el('audit-body');
    if (logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="table-empty">No audit log entries match.</td></tr>';
      return;
    }

    tbody.innerHTML = logs.map((entry) => {
      const actor = `${entry.api_key_name} (${entry.api_key_prefix}...)`;
      const target = entry.target_resource || '-';
      const details = entry.details || '-';
      return `
        <tr>
          <td class="text-muted text-sm" title="${escapeHtml(entry.timestamp)}">${escapeHtml(formatTimestamp(entry.timestamp))}</td>
          <td class="text-sm" title="${escapeHtml(actor)}">${escapeHtml(entry.api_key_name)} <span class="text-muted text-sm">(${escapeHtml(entry.api_key_prefix)}...)</span></td>
          <td class="font-mono text-sm">${escapeHtml(entry.client_ip)}</td>
          <td><span class="badge ${getActionBadgeClass(entry.action)}">${escapeHtml(entry.action)}</span></td>
          <td class="font-mono text-sm" title="${escapeHtml(target)}">${escapeHtml(target)}</td>
          <td class="text-sm" title="${escapeHtml(details)}">${escapeHtml(details)}</td>
        </tr>`;
    }).join('');
  } catch (e) {
    showError('audit-error', e.message);
  }
}

function getActionBadgeClass(action) {
  if (!action) return 'badge-scope';
  const act = String(action).toUpperCase();
  if (/CREATE|ADD|INSERT|REGISTER/.test(act)) return 'badge-action-create badge-success';
  if (/DELETE|DESTROY|REVOKE|REMOVE|PURGE/.test(act)) return 'badge-action-delete badge-danger';
  if (/UPDATE|EDIT|MODIFY|SET|ROTATE|RESTORE|LOCK|UNLOCK|GRANT/.test(act)) return 'badge-action-update badge-warning';
  if (/EXECUTE|TRIGGER|DEPLOY|GENERATE|RELOAD|REFETCH|RUN|TEST|DISPATCH/.test(act)) return 'badge-action-execute badge-info badge-highlight';
  if (/AUTH|LOGIN|SIGNIN|SIGNOUT|TOKEN/.test(act)) return 'badge-action-auth';
  return 'badge-scope';
}

function escapeHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Renders a server timestamp (`time::PrimitiveDateTime`, always UTC) in the viewer's local timezone
// as DD/MM/YYYY, HH:MM:SS ('en-GB').
function formatTimestamp(raw) {
  if (!raw) return '—';
  const hasTimezone = /[zZ]|[+-]\d{2}:?\d{2}$/.test(raw);
  const date = new Date(hasTimezone ? raw : `${raw}Z`);
  if (Number.isNaN(date.getTime())) return raw;
  return date.toLocaleString('en-GB');
}

function formatMaxAge(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value) || value <= 0) return '<span class="text-muted">Unlimited</span>';
  const units = [['d', 86400], ['h', 3600], ['m', 60]];
  for (const [suffix, size] of units) {
    if (value % size === 0) return `${value}s <span class="text-muted">/ ${value / size}${suffix}</span>`;
  }
  return `${value}s`;
}

// ── Wiring ───────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  if (window.location.protocol === 'file:') {
    showError(
      'login-error',
      "This dashboard must be opened through the daemon's own web server (http:// or https://), " +
      'not as a local file — opening index.html directly blocks every request this page makes.'
    );
    el('login-form')?.querySelectorAll('input, button')?.forEach((elem) => { elem.disabled = true; });
    return;
  }

  el('login-api-base').value = Session.apiBaseOverride;
  el('login-form').addEventListener('submit', (event) => {
    event.preventDefault();
    hideError('login-error');
    const apiKey = el('login-api-key').value.trim();
    const signingSecret = el('login-signing-secret').value.trim();
    if (!apiKey || !signingSecret) {
      showError('login-error', 'API Key and Signing Secret are required.');
      return;
    }
    Session.setApiBaseOverride(el('login-api-base').value);
    tryLogin(apiKey, signingSecret);
  });

  (el('logout-btn') || el('btn-logout'))?.addEventListener('click', logout);
  (el('refresh-btn') || el('btn-refresh'))?.addEventListener('click', () => refreshActiveTab());

  // Delegated Endpoints table actions
  el('endpoints-body')?.addEventListener('click', async (event) => {
    const btn = event.target.closest('button');
    if (!btn) return;
    if (btn.dataset.copy !== undefined) {
      await copyToClipboard(btn.dataset.copy, btn);
    } else if (btn.dataset.editEndpoint) {
      const target = endpointsById.get(btn.dataset.editEndpoint);
      if (target) await openEndpointModal('edit', target);
    } else if (btn.dataset.deleteEndpoint) {
      if (!confirm('Delete this endpoint?')) return;
      try {
        await apiCall('DELETE', `/api/endpoints/${btn.dataset.deleteEndpoint}`);
        showToast('Endpoint deleted', 'success');
        await loadEndpoints();
      } catch (e) {
        showToast(e.message || 'Failed to delete endpoint', 'error');
      }
    }
  });

  // Delegated Keys table actions & selection
  el('keys-body')?.addEventListener('click', async (event) => {
    const btn = event.target.closest('button');
    if (!btn) return;
    if (btn.dataset.deleteKey) {
      if (!confirm('Delete this key?')) return;
      await deleteKey(btn.dataset.deleteKey);
    } else if (btn.dataset.editKey) {
      const target = keysById.get(btn.dataset.editKey);
      if (target) showKeyForm(target);
    } else if (btn.dataset.rotateKey) {
      await rotateKey(btn.dataset.rotateKey);
    } else if (btn.dataset.rotateSecret) {
      await rotateSecret(btn.dataset.rotateSecret);
    }
  });
  el('keys-body')?.addEventListener('change', (event) => {
    const cb = event.target;
    if (!(cb instanceof HTMLInputElement) || !cb.classList.contains('row-select')) return;
    if (cb.checked) selectedKeyIds.add(cb.dataset.id);
    else selectedKeyIds.delete(cb.dataset.id);
    updateKeySelectionControls();
  });
  el('select-all-keys')?.addEventListener('change', (event) => {
    const checked = event.target.checked;
    document.querySelectorAll('#keys-body .row-select').forEach((cb) => {
      cb.checked = checked;
      if (checked) selectedKeyIds.add(cb.dataset.id);
      else selectedKeyIds.delete(cb.dataset.id);
    });
    updateKeySelectionControls();
  });
  el('delete-selected-keys')?.addEventListener('click', () => batchDeleteKeys());

  // Delegated group toggle in Edit Key modal
  el('kf-groups-list')?.addEventListener('change', (event) => {
    const cb = event.target;
    if (cb instanceof HTMLInputElement && cb.type === 'checkbox') {
      handleKeyGroupToggle(cb);
    }
  });

  el('endpoint-form')?.addEventListener('submit', (event) => submitEndpointForm('create', event));
  el('edit-endpoint-form')?.addEventListener('submit', (event) => submitEndpointForm('edit', event));
  el('open-create-endpoint')?.addEventListener('click', () => openEndpointModal('create', null));

  el('key-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideError('key-error');
    const existing = currentEditingKey;
    const isEditingMaster = Boolean(existing?.is_master);
    try {
      if (existing) {
        const payload = isEditingMaster
          ? { bound_ips: el('kf-bound-ips').value.trim() }
          : {
              name: el('kf-name').value.trim(),
              bound_ips: el('kf-bound-ips').value.trim(),
              ...(me.is_master ? { can_manage_keys: el('kf-can-manage-keys')?.checked || false } : {}),
            };
        await apiCall('PUT', `/api/keys/${existing.id}`, payload);
        showToast('API key updated', 'success');
        closeKeyModal();
        await loadKeys();
      } else {
        const payload = {
          name: el('kf-name').value.trim(),
          bound_ips: el('kf-bound-ips').value.trim() || null,
          can_manage_keys: el('kf-can-manage-keys')?.checked || false,
        };
        const minted = await apiCall('POST', '/api/keys', payload);
        closeKeyModal();
        await loadKeys();
        showMintedKey(minted);
      }
    } catch (err) {
      showError('key-error', (existing ? 'Update' : 'Create') + ' failed: ' + err.message);
    }
  });

  el('btn-open-create-key')?.addEventListener('click', () => showKeyForm(null));
  el('btn-copy-minted-key')?.addEventListener('click', (e) => copyToClipboard(el('minted-api-key')?.textContent, e.currentTarget));
  el('btn-copy-minted-secret')?.addEventListener('click', (e) => copyToClipboard(el('minted-signing-secret')?.textContent, e.currentTarget));

  window.addEventListener('scroll', () => {
    el('top-bar')?.classList.toggle('stuck', window.scrollY > 4);
  }, { passive: true });

  // Unified modal close wiring (buttons, backdrop click, Escape key)
  const modalClosers = [
    { id: 'create-key-modal', close: closeKeyModal, buttons: ['kf-cancel', 'create-key-close-x'] },
    {
      id: 'secret-reveal-modal',
      close: () => {
        el('minted-key-box')?.classList.add('hidden');
        el('minted-api-key').textContent = '';
        el('minted-signing-secret').textContent = '';
        closeModal('secret-reveal-modal');
      },
      buttons: ['minted-key-dismiss', 'secret-reveal-close-x'],
    },
    { id: 'create-endpoint-modal', close: closeCreateEndpointModal, buttons: ['create-endpoint-close', 'create-endpoint-cancel'] },
    { id: 'edit-endpoint-modal', close: closeEditEndpointModal, buttons: ['edit-endpoint-close', 'edit-endpoint-cancel'] },
    { id: 'reassign-dialog', close: closeReassignDialog, buttons: [] },
  ];

  for (const cfg of modalClosers) {
    for (const btnId of cfg.buttons) {
      el(btnId)?.addEventListener('click', cfg.close);
    }
    el(cfg.id)?.addEventListener('click', (event) => {
      if (event.target.id === cfg.id) cfg.close();
    });
  }

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    for (const cfg of modalClosers) {
      if (!el(cfg.id)?.classList.contains('hidden')) cfg.close();
    }
  });

  // Audit filter & pagination wiring
  el('audit-search-btn')?.addEventListener('click', triggerAuditSearch);
  el('audit-clear-btn')?.addEventListener('click', clearAuditFilters);
  ['audit-action-filter', 'audit-ip-filter', 'audit-key-filter'].forEach((id) => {
    el(id)?.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        triggerAuditSearch();
      }
    });
  });
  ['audit-since-filter', 'audit-until-filter'].forEach((id) => {
    el(id)?.addEventListener('change', triggerAuditSearch);
  });
  el('audit-btn-prev')?.addEventListener('click', () => {
    auditOffset = Math.max(0, auditOffset - AUDIT_PAGE_SIZE);
    loadAuditLogs();
  });
  el('audit-btn-next')?.addEventListener('click', () => {
    if (!auditHasMore) return;
    auditOffset += AUDIT_PAGE_SIZE;
    loadAuditLogs();
  });

  // Tabs (click + arrow key navigation per WAI-ARIA tablist pattern)
  const tabList = document.querySelector('.tab-nav[role="tablist"]');
  tabList?.addEventListener('click', (event) => {
    const btn = event.target.closest('.tab-btn');
    if (btn?.dataset.tab) activateTab(btn.dataset.tab);
  });
  tabList?.addEventListener('keydown', (event) => {
    const visibleTabs = Array.from(tabList.querySelectorAll('.tab-btn:not(.hidden)'));
    const idx = visibleTabs.indexOf(document.activeElement);
    if (idx === -1) return;
    let nextIdx = -1;
    if (event.key === 'ArrowRight') nextIdx = (idx + 1) % visibleTabs.length;
    else if (event.key === 'ArrowLeft') nextIdx = (idx - 1 + visibleTabs.length) % visibleTabs.length;
    else if (event.key === 'Home') nextIdx = 0;
    else if (event.key === 'End') nextIdx = visibleTabs.length - 1;
    if (nextIdx !== -1) {
      event.preventDefault();
      visibleTabs[nextIdx].focus();
      activateTab(visibleTabs[nextIdx].dataset.tab);
    }
  });

  if (Session.isSet()) {
    tryLogin(Session.apiKey, Session.signingSecret);
  }
});
