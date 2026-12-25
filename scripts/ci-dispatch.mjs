#!/usr/bin/env node
// Dispatch Forgejo workflow(s) once all peer Layer checks/runs are success.
const {
  GITHUB_SERVER_URL,
  GITHUB_REPOSITORY,
  HEAD_SHA,
  GITHUB_SHA,
  BEFORE_SHA = '',
  SELF_CONTEXT = '',
  FORCE_ALL = 'false',
  API_TOKEN,
  REG_TOKEN,
  WAIT_CONTEXTS = '',
  WAIT_RUN_TITLES = '',
  DISPATCH_WORKFLOWS = '',
  DISPATCH_TARGET_CONTEXTS = '',
  DISPATCH_TARGET_RUN_TITLES = '',
  DISPATCH_REF = 'master',
} = process.env;

const sha = (HEAD_SHA || GITHUB_SHA || '').trim();
const waitCtxs = WAIT_CONTEXTS.split(',').map((s) => s.trim()).filter(Boolean);
const waitTitles = WAIT_RUN_TITLES.split(',').map((s) => s.trim()).filter(Boolean);
const targets = DISPATCH_WORKFLOWS.split(',').map((s) => s.trim()).filter(Boolean);
const targetCtxs = DISPATCH_TARGET_CONTEXTS.split(',').map((s) => s.trim());
const targetTitles = DISPATCH_TARGET_RUN_TITLES.split(',').map((s) => s.trim());
const tokens = [API_TOKEN, REG_TOKEN].filter(Boolean);

if (!GITHUB_SERVER_URL || !GITHUB_REPOSITORY || !sha || targets.length === 0) {
  console.error('Missing required env vars for ci-dispatch.mjs');
  process.exit(1);
}
if (!/^[0-9a-f]{40}$/i.test(sha)) {
  console.error(`Invalid commit SHA for ci-dispatch.mjs: ${sha}`);
  process.exit(1);
}
if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(GITHUB_REPOSITORY)) {
  console.error(`Invalid repository format for ci-dispatch.mjs: ${GITHUB_REPOSITORY}`);
  process.exit(1);
}
let serverUrl;
try {
  serverUrl = new URL(GITHUB_SERVER_URL);
} catch {
  console.error(`Invalid GITHUB_SERVER_URL for ci-dispatch.mjs: ${GITHUB_SERVER_URL}`);
  process.exit(1);
}
if (serverUrl.protocol !== 'https:') {
  console.error(`Refusing non-HTTPS GITHUB_SERVER_URL: ${serverUrl.protocol}`);
  process.exit(1);
}
if (tokens.length === 0) {
  console.error('Missing API_TOKEN / REG_TOKEN for ci-dispatch.mjs');
  process.exit(1);
}
for (const file of targets) {
  if (!/^[A-Za-z0-9._-]+\.yml$/.test(file)) {
    console.error(`Invalid workflow filename: ${file}`);
    process.exit(1);
  }
}

const ACTIVE_OR_DONE = new Set([
  'waiting', 'pending', 'queued', 'running', 'in_progress', 'success', 'blocked',
]);

async function fetchJsonWithFallback(url) {
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      headers: { Authorization: `token ${tok}`, Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(30_000),
    });
    if (res.ok) {
      return res.status === 204 ? null : res.json();
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} for ${url}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed GET ${url}`);
}

async function fetchRunsByTitle(targetSha, neededTitles) {
  const shaLower = targetSha.toLowerCase();
  const needed = new Set(neededTitles.filter(Boolean));
  const latest = new Map();
  const maxPages = 5;
  for (let page = 1; page <= maxPages; page++) {
    const url = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/actions/runs?limit=50&page=${page}`;
    const body = await fetchJsonWithFallback(url);
    const runs = body.workflow_runs || [];
    for (const r of runs) {
      const rsha = (r.commit_sha || r.head_sha || '').toLowerCase();
      if (rsha !== shaLower) continue;
      const title = (r.title || '').trim();
      if (!title) continue;
      const prev = latest.get(title);
      if (!prev || (r.id || 0) > (prev.id || 0)) {
        latest.set(title, r);
      }
    }
    if (runs.length < 50) break;
    if (needed.size > 0 && [...needed].every((t) => latest.has(t))) break;
  }
  return new Map([...latest.entries()].map(([k, v]) => [k, (v.status || 'missing').toLowerCase()]));
}

async function dispatchOne(file) {
  const url = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/actions/workflows/${file}/dispatches`;
  const payload = JSON.stringify({ ref: DISPATCH_REF, inputs: { head_sha: sha } });
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `token ${tok}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(30_000),
      body: payload,
    });
    if (res.ok || res.status === 204) {
      console.log(`Dispatched ${file} for ${sha} (HTTP ${res.status})`);
      return;
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} dispatching ${file}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed to dispatch ${file}`);
}

function matchGlob(file, pattern) {
  let regexStr = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 2;
        } else {
          regexStr += '.*';
          i += 1;
        }
      } else {
        regexStr += '[^/]*';
      }
    } else if ('.+^${}()|[]\\'.includes(c)) {
      regexStr += '\\' + c;
    } else {
      regexStr += c;
    }
  }
  return new RegExp(`^${regexStr}$`).test(file);
}

const CONTEXT_PATHS = {
  'CI Rust / rust (push)': [
    'src/**', 'tests/**', 'vendor/**', 'static/**', 'tests_blackbox/**',
    'Cargo.toml', 'Cargo.lock', '.cargo/**',
    '.forgejo/workflows/**', '.github/workflows/**', 'scripts/**',
    'Dockerfile*', '.dockerignore', 'docker-compose.yml',
  ],
  'CI Fmt / fmt (push)': [
    'src/**', 'tests/**', 'vendor/**', 'Cargo.toml', 'Cargo.lock', '.cargo/**',
    '.forgejo/workflows/**', '.github/workflows/**', 'scripts/**',
    'Dockerfile*', '.dockerignore', 'docker-compose.yml',
  ],
  'CI Audit / audit (push)': [
    'src/**', 'tests/**', 'vendor/**', 'Cargo.toml', 'Cargo.lock', '.cargo/**',
    '.forgejo/workflows/**', '.github/workflows/**', 'scripts/**',
    'Dockerfile*', '.dockerignore', 'docker-compose.yml',
    'docs/**', 'README.md', 'AGENT.MD', 'tests_blackbox/**',
  ],
  'CI Web / web (push)': [
    'static/**', 'public/**', 'frontend/**', '**/*.html', '**/*.css',
    '**/*.js', '**/*.svg', 'tests_blackbox/**', '.forgejo/workflows/**', '.github/workflows/**',
  ],
};

function contextTriggered(ctx, changedFiles) {
  if (!changedFiles) return true; // Fail closed: require peer if diff unavailable.
  const pats = CONTEXT_PATHS[ctx];
  if (!pats) return true;
  return changedFiles.some((f) => pats.some((p) => matchGlob(f, p)));
}

async function fetchChangedFiles(targetSha) {
  if (FORCE_ALL === 'true') return null;
  if (!/^[0-9a-f]{40}$/i.test(BEFORE_SHA) || /^0+$/.test(BEFORE_SHA)) return null;
  try {
    const url = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/compare/${BEFORE_SHA}...${targetSha}`;
    const body = await fetchJsonWithFallback(url);
    const files = (body && Array.isArray(body.files)) ? body.files : null;
    if (!files || files.length === 0) return null;
    const paths = files
      .flatMap((f) => [f.filename || f.name || '', f.previous_filename || ''])
      .filter(Boolean);
    return paths.length > 0 ? paths : null;
  } catch (err) {
    console.warn(`Could not fetch changed files (${err.message}); requiring all peers.`);
    return null;
  }
}

async function main() {
  let byCtx = new Map();
  let byTitle = new Map();
  const changedFiles = await fetchChangedFiles(sha);
  if (changedFiles) {
    console.log(`Changed files (${changedFiles.length}): ${changedFiles.slice(0, 20).join(', ')}`);
    const rustRelevant = contextTriggered('CI Rust / rust (push)', changedFiles);
    if (!rustRelevant) {
      console.log('No Rust/CI/Dockerfile changes detected; skipping Layer 2 E2E dispatch.');
      return;
    }
  }

  if (waitCtxs.length > 0 || targetCtxs.some(Boolean)) {
    const statusUrl = `${GITHUB_SERVER_URL}/api/v1/repos/${GITHUB_REPOSITORY}/commits/${sha}/status`;
    const body = await fetchJsonWithFallback(statusUrl);
    byCtx = new Map((body.statuses || []).map((s) => [s.context, (s.status || 'missing').toLowerCase()]));
  }
  if (waitTitles.length > 0 || targetTitles.some(Boolean)) {
    byTitle = await fetchRunsByTitle(sha, [...waitTitles, ...targetTitles]);
  }

  for (const ctx of waitCtxs) {
    if (ctx === SELF_CONTEXT) continue;
    if (!contextTriggered(ctx, changedFiles)) {
      console.log(`Peer status ${ctx}: not triggered by changed paths; skipping wait.`);
      continue;
    }
    const st = byCtx.get(ctx) || 'missing';
    console.log(`Peer status ${ctx}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer checks are success yet; skipping dispatch.');
      return;
    }
  }
  for (const title of waitTitles) {
    const st = byTitle.get(title) || 'missing';
    console.log(`Peer run ${title}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer workflow_dispatch runs are success yet; skipping dispatch.');
      return;
    }
  }

  for (let i = 0; i < targets.length; i++) {
    const file = targets[i];
    const tctx = targetCtxs[i] || '';
    const ttitle = targetTitles[i] || '';
    if (tctx) {
      const st = byCtx.get(tctx) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (status ${tctx}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    if (ttitle) {
      const st = byTitle.get(ttitle) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (run ${ttitle}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    await dispatchOne(file);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
