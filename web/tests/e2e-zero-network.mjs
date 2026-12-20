import { spawn } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const WEB_DIR = resolve(__dirname, '..');
const PORT = 4179;
const HOST = '127.0.0.1';
const BASE_URL = `http://${HOST}:${PORT}/`;
const SCREENSHOT_PATH = '/tmp/aztec-pq-demo-e2e.png';
const PROVE_TIMEOUT_MS = 10 * 60 * 1000;

const require = createRequire(import.meta.url);

function loadPlaywright() {
  const candidates = [
    resolve(WEB_DIR, 'node_modules/playwright'),
    '/mnt/user-data/zac/aztec-bakeoff/aztec-zkvm/node_modules/playwright',
  ];
  for (const c of candidates) {
    if (existsSync(c)) return require(c);
  }
  return require('playwright');
}

function findChromiumExecutable(chromium) {
  if (process.env.CHROMIUM_PATH && existsSync(process.env.CHROMIUM_PATH)) {
    return process.env.CHROMIUM_PATH;
  }
  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && existsSync(defaultPath)) return defaultPath;
  } catch {
    // fallback below
  }
  for (const root of ['/opt/ms-playwright', resolve(homedir(), '.cache/ms-playwright')]) {
    if (!existsSync(root)) continue;
    const dirs = readdirSync(root).filter((d) => d.startsWith('chromium-')).sort().reverse();
    for (const dir of dirs) {
      const candidate = resolve(root, dir, 'chrome-linux64/chrome');
      if (existsSync(candidate)) return candidate;
    }
    const shellDirs = readdirSync(root).filter((d) => d.startsWith('chromium_headless_shell-')).sort().reverse();
    for (const dir of shellDirs) {
      const candidate = resolve(root, dir, 'chrome-headless-shell-linux64/chrome-headless-shell');
      if (existsSync(candidate)) return candidate;
    }
  }
  return undefined;
}

function isAllowedUrl(rawUrl) {
  if (rawUrl.startsWith('data:') || rawUrl.startsWith('blob:') || rawUrl.startsWith('about:')) {
    return true;
  }
  try {
    const parsed = new URL(rawUrl);
    if (!['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol)) return false;
    return parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  } catch {
    return false;
  }
}

async function waitForServer(url, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for preview server at ${url}`);
}

function startPreviewServer() {
  const child = spawn(
    'npx',
    ['vite', 'preview', '--host', HOST, '--port', String(PORT), '--strictPort'],
    { cwd: WEB_DIR, stdio: ['ignore', 'pipe', 'pipe'], detached: true },
  );
  child.stdout.on('data', (chunk) => {
    const text = chunk.toString().trim();
    if (text) process.stdout.write(`[vite] ${text}\n`);
  });
  child.stderr.on('data', (chunk) => {
    const text = chunk.toString().trim();
    if (text) process.stderr.write(`[vite:err] ${text}\n`);
  });
  return child;
}

async function stopPreviewServer(child) {
  if (!child || child.exitCode !== null || child.killed) return;
  const pid = child.pid;
  try {
    process.kill(-pid, 'SIGTERM');
  } catch {
    try {
      child.kill('SIGTERM');
    } catch {
      return;
    }
  }
  await new Promise((resolveStop) => {
    const timer = setTimeout(() => {
      try {
        process.kill(-pid, 'SIGKILL');
      } catch {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }
      resolveStop();
    }, 5000);
    child.once('exit', () => {
      clearTimeout(timer);
      resolveStop();
    });
  });
}

async function waitForProveDone(page, side, label) {
  const statusSel = `[data-testid="status-${side}"]`;
  const btnProveSel = `[data-testid="btn-prove-${side}"]`;
  const start = Date.now();
  let lastStatus = '';
  let sawBusy = false;

  while (Date.now() - start < PROVE_TIMEOUT_MS) {
    const state = await page.evaluate(
      ({ statusSel, btnProveSel }) => {
        const el = document.querySelector(statusSel);
        const btn = document.querySelector(btnProveSel);
        return {
          phase: el?.getAttribute('data-phase') ?? '',
          text: el?.textContent?.trim() ?? '',
          busy: Boolean(btn?.hasAttribute('disabled')),
        };
      },
      { statusSel, btnProveSel },
    );
    if (state.busy || (state.phase && state.phase !== 'idle' && state.phase !== 'verified')) {
      sawBusy = true;
    }
    if (state.text && state.text !== lastStatus) {
      lastStatus = state.text;
      console.log(`  [${label}] (${((Date.now() - start) / 1000).toFixed(1)}s) phase=${state.phase}: ${state.text}`);
    }
    if (state.phase === 'error') {
      throw new Error(`${label} failed with worker error: ${state.text}`);
    }
    if (state.phase === 'verified' && !state.busy && sawBusy) {
      return { wallMs: Date.now() - start, statusText: state.text };
    }
    await page.waitForTimeout(300);
  }
  throw new Error(`${label} timed out after ${PROVE_TIMEOUT_MS}ms (last status: ${lastStatus})`);
}

async function runSide(page, scenario, side) {
  const label = `${scenario}/${side}`;
  console.log(`\n=== Running ${label} ===`);

  await page.locator(`[data-testid="btn-prove-${side}"]`).waitFor({ state: 'visible' });
  await page.waitForFunction(
    (sel) => {
      const btn = document.querySelector(sel);
      return Boolean(btn && !btn.hasAttribute('disabled'));
    },
    `[data-testid="btn-prove-${side}"]`,
    { timeout: 30000 },
  );

  await page.click(`[data-testid="btn-prove-${side}"]`);
  const proveInfo = await waitForProveDone(page, side, label);
  const metrics = await page.evaluate((s) => ({
    proveMs: document.querySelector(`[data-testid="${s}-prove-ms"]`)?.textContent?.trim() ?? '',
    verifyMs: document.querySelector(`[data-testid="${s}-verify-ms"]`)?.textContent?.trim() ?? '',
    proofSize: document.querySelector(`[data-testid="${s}-proof-size"]`)?.textContent?.trim() ?? '',
    work: document.querySelector(`[data-testid="${s}-work"]`)?.textContent?.trim() ?? '',
  }), side);

  for (const [k, v] of Object.entries({ proveMs: metrics.proveMs, verifyMs: metrics.verifyMs, proofSize: metrics.proofSize })) {
    if (!v || v === '—') {
      throw new Error(`${label}: expected non-empty ${k}, got "${v}"`);
    }
  }
  return { label, proveWallMs: proveInfo.wallMs, metrics };
}

async function main() {
  const { chromium } = loadPlaywright();
  const blockedExternal = [];
  const failed404s = [];
  const consoleErrors = [];
  const pageErrors = [];
  const results = [];

  let server = null;
  let browser = null;

  const cleanup = async () => {
    if (browser) {
      await browser.close().catch(() => {});
      browser = null;
    }
    if (server) {
      await stopPreviewServer(server);
      server = null;
    }
  };

  try {
    console.log(`Starting preview server on ${BASE_URL}...`);
    server = startPreviewServer();
    await waitForServer(BASE_URL);

    const executablePath = findChromiumExecutable(chromium);
    console.log(`Launching Chromium: ${executablePath ?? '(playwright default)'}`);
    browser = await chromium.launch({ headless: true, executablePath });
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const page = await context.newPage();

    await page.route('**/*', async (route) => {
      const reqUrl = route.request().url();
      if (!isAllowedUrl(reqUrl)) {
        blockedExternal.push(reqUrl);
        console.error(`[BLOCKED EXTERNAL] ${reqUrl}`);
        await route.abort('blockedbyclient');
        return;
      }
      await route.continue();
    });

    page.on('request', (req) => {
      const reqUrl = req.url();
      if (!isAllowedUrl(reqUrl) && !blockedExternal.includes(reqUrl)) {
        blockedExternal.push(reqUrl);
        console.error(`[DETECTED EXTERNAL] ${reqUrl}`);
      }
    });

    page.on('response', (res) => {
      if (res.status() >= 400) {
        failed404s.push(`${res.status()} ${res.url()}`);
        console.error(`[HTTP ${res.status()}] ${res.url()}`);
      }
    });

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
        console.error(`[CONSOLE ERROR] ${msg.text()}`);
      }
    });

    page.on('pageerror', (err) => {
      pageErrors.push(err.message || String(err));
      console.error(`[PAGE ERROR] ${err.message || err}`);
    });

    await page.goto(BASE_URL, { waitUntil: 'networkidle' });

    const crossOriginIsolated = await page.evaluate(() => Boolean(window.crossOriginIsolated));
    console.log(`window.crossOriginIsolated = ${crossOriginIsolated}`);
    if (!crossOriginIsolated) {
      throw new Error('Expected window.crossOriginIsolated === true');
    }

    for (const scenario of ['token', 'eth_sig', 'zkpassport']) {
      await page.click(`[data-testid="tab-${scenario}"]`);
      results.push(await runSide(page, scenario, 'v6'));
      results.push(await runSide(page, scenario, 'pq'));
    }

    const summaryRows = await page.evaluate(() => {
      const table = document.querySelector('[data-testid="summary-table"]');
      if (!table) return [];
      return Array.from(table.querySelectorAll('tbody tr')).map((tr) => ({
        testId: tr.getAttribute('data-testid') ?? '',
        cells: Array.from(tr.querySelectorAll('td')).map((td) => td.textContent?.trim() ?? ''),
      }));
    });
    console.log('\n=== Summary Table ===');
    console.log(JSON.stringify(summaryRows, null, 2));

    if (summaryRows.length !== 3) {
      throw new Error(`Expected 3 rows in summary table, got ${summaryRows.length}`);
    }
    for (const row of summaryRows) {
      if (row.cells.length !== 5) {
        throw new Error(`Expected 5 columns in ${row.testId}, got ${row.cells.length}`);
      }
      if (row.cells.some((c) => !c || c === '—')) {
        throw new Error(`Summary row ${row.testId} has unpopulated cell(s): ${JSON.stringify(row.cells)}`);
      }
    }

    await page.screenshot({ path: SCREENSHOT_PATH, fullPage: true });
    console.log(`Saved screenshot to ${SCREENSHOT_PATH}`);

    const report = {
      verdict:
        blockedExternal.length === 0 &&
        failed404s.length === 0 &&
        consoleErrors.length === 0 &&
        pageErrors.length === 0 &&
        results.length === 6
          ? 'PASS'
          : 'FAIL',
      crossOriginIsolated,
      blockedExternal,
      failed404s,
      consoleErrors,
      pageErrors,
      results,
      summaryRows,
      screenshot: SCREENSHOT_PATH,
    };

    console.log('\n=== E2E_AUDIT_REPORT_JSON ===');
    console.log(JSON.stringify(report, null, 2));
    if (report.verdict !== 'PASS') process.exitCode = 1;
  } finally {
    await cleanup();
  }
}

main().catch((err) => {
  console.error('E2E audit failed:', err);
  process.exit(1);
});
