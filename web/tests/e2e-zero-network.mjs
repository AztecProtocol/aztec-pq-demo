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
const TAMPER_TIMEOUT_MS = 2 * 60 * 1000;

const require = createRequire(import.meta.url);

function loadPlaywright() {
  const candidates = [
    resolve(WEB_DIR, 'node_modules/playwright'),
    '/mnt/user-data/zac/aztec-bakeoff/aztec-zkvm/node_modules/playwright',
  ];
  for (const c of candidates) {
    if (existsSync(c)) {
      return require(c);
    }
  }
  return require('playwright');
}

function findChromiumExecutable(chromium) {
  if (process.env.CHROMIUM_PATH && existsSync(process.env.CHROMIUM_PATH)) {
    return process.env.CHROMIUM_PATH;
  }
  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && existsSync(defaultPath)) {
      return defaultPath;
    }
  } catch {
    // fallback below
  }
  const roots = [
    '/opt/ms-playwright',
    resolve(homedir(), '.cache/ms-playwright'),
  ];
  for (const root of roots) {
    if (!existsSync(root)) continue;
    const dirs = readdirSync(root)
      .filter((d) => d.startsWith('chromium-'))
      .sort()
      .reverse();
    for (const dir of dirs) {
      const candidate = resolve(root, dir, 'chrome-linux64/chrome');
      if (existsSync(candidate)) return candidate;
    }
    const shellDirs = readdirSync(root)
      .filter((d) => d.startsWith('chromium_headless_shell-'))
      .sort()
      .reverse();
    for (const dir of shellDirs) {
      const candidate = resolve(root, dir, 'chrome-headless-shell-linux64/chrome-headless-shell');
      if (existsSync(candidate)) return candidate;
    }
  }
  return undefined;
}

function isAllowedUrl(rawUrl) {
  if (
    rawUrl.startsWith('data:') ||
    rawUrl.startsWith('blob:') ||
    rawUrl.startsWith('about:')
  ) {
    return true;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:' && parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
      return false;
    }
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
    {
      cwd: WEB_DIR,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    },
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

async function waitForProveDone(page, side, label, prevStatusText) {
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
    if (
      state.phase === 'verified' &&
      !state.busy &&
      state.text.includes('Verified') &&
      (sawBusy || state.text !== prevStatusText)
    ) {
      return { wallMs: Date.now() - start, statusText: state.text };
    }
    await page.waitForTimeout(300);
  }
  throw new Error(`${label} timed out after ${PROVE_TIMEOUT_MS}ms (last status: ${lastStatus})`);
}

async function waitForTamperDone(page, side, label) {
  const badgeSel = `[data-testid="tamper-badge-${side}"]`;
  const statusSel = `[data-testid="status-${side}"]`;
  const detailSel = `[data-testid="tamper-detail-${side}"]`;
  const start = Date.now();

  while (Date.now() - start < TAMPER_TIMEOUT_MS) {
    const state = await page.evaluate(
      ({ badgeSel, statusSel, detailSel }) => {
        const statusEl = document.querySelector(statusSel);
        const badgeEl = document.querySelector(badgeSel);
        const detailEl = document.querySelector(detailSel);
        return {
          phase: statusEl?.getAttribute('data-phase') ?? '',
          statusText: statusEl?.textContent?.trim() ?? '',
          badgeText: badgeEl?.textContent?.trim() ?? '',
          detailText: detailEl?.textContent?.trim() ?? '',
        };
      },
      { badgeSel, statusSel, detailSel },
    );
    if (state.phase === 'error') {
      throw new Error(`${label} tamper failed with worker error: ${state.statusText}`);
    }
    if (state.badgeText) {
      console.log(`  [${label} tamper] ${state.badgeText} — ${state.detailText}`);
      return state;
    }
    await page.waitForTimeout(250);
  }
  throw new Error(`${label} tamper timed out after ${TAMPER_TIMEOUT_MS}ms`);
}

async function readCardMetrics(page, side) {
  return page.evaluate((side) => {
    const card = document.querySelector(`[data-testid="card-${side}"]`);
    const rows = {};
    if (card) {
      for (const tr of card.querySelectorAll('.metrics-table tr')) {
        const th = tr.querySelector('th')?.textContent?.trim() ?? '';
        const td = tr.querySelector('td')?.textContent?.trim() ?? '';
        if (th) rows[th] = td;
      }
      for (const er of card.querySelectorAll('.effect-row')) {
        const spans = er.querySelectorAll('span');
        if (spans.length === 2) {
          rows[`effect:${spans[0].textContent?.trim()}`] = spans[1].textContent?.trim() ?? '';
        }
      }
    }
    return {
      zkBadge: document.querySelector(`[data-testid="${side}-zk-badge"]`)?.textContent?.trim() ?? '',
      proveMs: document.querySelector(`[data-testid="${side}-prove-ms"]`)?.textContent?.trim() ?? '',
      verifyMs: document.querySelector(`[data-testid="${side}-verify-ms"]`)?.textContent?.trim() ?? '',
      proofSize: document.querySelector(`[data-testid="${side}-proof-size"]`)?.textContent?.trim() ?? '',
      verifiedBadge: document.querySelector(`[data-testid="${side}-verified-badge"]`)?.textContent?.trim() ?? '',
      pqRows: document.querySelector('[data-testid="pq-rows"]')?.textContent?.trim() ?? '',
      v6PeakHeap: document.querySelector('[data-testid="v6-peak-heap"]')?.textContent?.trim() ?? '',
      v6Gates: document.querySelector('[data-testid="v6-gates"]')?.textContent?.trim() ?? '',
      v6FeePayer: document.querySelector('[data-testid="v6-fee-payer"]')?.textContent?.trim() ?? '',
      rows,
    };
  }, side);
}

async function runSide(page, scenario, side, expectedZkText) {
  const label = `${scenario}/${side}${expectedZkText ? ` (${expectedZkText})` : ''}`;
  console.log(`\n=== Running ${label} ===`);

  // Ensure button is enabled before clicking.
  await page.locator(`[data-testid="btn-prove-${side}"]`).waitFor({ state: 'visible' });
  await page.waitForFunction(
    (sel) => {
      const btn = document.querySelector(sel);
      return Boolean(btn && !btn.hasAttribute('disabled'));
    },
    `[data-testid="btn-prove-${side}"]`,
    { timeout: 30000 },
  );

  const prevStatusText = await page.evaluate(
    (sel) => document.querySelector(sel)?.textContent?.trim() ?? '',
    `[data-testid="status-${side}"]`,
  );

  // Clear previous tamper badge check naturally by tracking prove_ok status text + button click.
  await page.click(`[data-testid="btn-prove-${side}"]`);
  const proveInfo = await waitForProveDone(page, side, label, prevStatusText);
  const metrics = await readCardMetrics(page, side);

  if (!metrics.verifiedBadge.includes('VERIFIED')) {
    throw new Error(`${label}: expected VERIFIED badge, got "${metrics.verifiedBadge}"`);
  }
  if (expectedZkText && !metrics.zkBadge.includes(expectedZkText)) {
    throw new Error(`${label}: expected ZK badge "${expectedZkText}", got "${metrics.zkBadge}"`);
  }
  if (side === 'v6') {
    if (!metrics.v6PeakHeap || metrics.v6PeakHeap === '—') {
      throw new Error(`${label}: expected real v6 peak WASM heap measurement, got "${metrics.v6PeakHeap}"`);
    }
    if (!metrics.v6Gates.includes('circuits') || !/\d/.test(metrics.v6Gates)) {
      throw new Error(`${label}: expected real v6 profiled gate count, got "${metrics.v6Gates}"`);
    }
    if (!metrics.v6FeePayer || /^0x0+$/.test(metrics.v6FeePayer)) {
      throw new Error(`${label}: expected non-zero SponsoredFPC feePayer, got "${metrics.v6FeePayer}"`);
    }
  }

  // Click Tamper 1 Byte & Re-verify
  await page.click(`[data-testid="btn-tamper-${side}"]`);
  const tamper = await waitForTamperDone(page, side, label);
  if (tamper.badgeText !== 'REJECTED') {
    throw new Error(`${label}: expected tamper badge REJECTED, got "${tamper.badgeText}"`);
  }

  return {
    label,
    scenario,
    side,
    zkBadge: metrics.zkBadge,
    proveWallMs: proveInfo.wallMs,
    metrics,
    tamper: {
      badge: tamper.badgeText,
      detail: tamper.detailText,
    },
  };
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
      try {
        await browser.close();
      } catch {
        // ignore
      }
      browser = null;
    }
    if (server) {
      await stopPreviewServer(server);
      server = null;
    }
  };

  const onSignal = (sig) => {
    console.error(`\nReceived ${sig}, cleaning up...`);
    cleanup().finally(() => process.exit(1));
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);

  try {
    console.log(`Starting preview server on ${BASE_URL}...`);
    server = startPreviewServer();
    await waitForServer(BASE_URL);
    console.log('Preview server is ready.');

    const executablePath = findChromiumExecutable(chromium);
    console.log(`Launching Chromium: ${executablePath ?? '(playwright default)'}`);
    browser = await chromium.launch({ headless: true, executablePath });
    const context = await browser.newContext({ viewport: { width: 1440, height: 1100 } });
    const page = await context.newPage();

    // Strict zero-network interceptor.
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

    // Secondary visibility check for any request emitted on the page/workers.
    page.on('request', (req) => {
      const reqUrl = req.url();
      if (!isAllowedUrl(reqUrl) && !blockedExternal.includes(reqUrl)) {
        blockedExternal.push(reqUrl);
        console.error(`[DETECTED EXTERNAL] ${reqUrl}`);
      }
    });

    page.on('response', (res) => {
      const status = res.status();
      if (status >= 400) {
        const entry = `${status} ${res.url()}`;
        failed404s.push(entry);
        console.error(`[HTTP ${status}] ${res.url()}`);
      }
    });

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        consoleErrors.push(text);
        console.error(`[CONSOLE ERROR] ${text}`);
      }
    });

    page.on('pageerror', (err) => {
      const text = err.message || String(err);
      pageErrors.push(text);
      console.error(`[PAGE ERROR] ${text}`);
    });

    await page.goto(BASE_URL, { waitUntil: 'networkidle' });

    const crossOriginIsolated = await page.evaluate(() => Boolean(window.crossOriginIsolated));
    console.log(`window.crossOriginIsolated = ${crossOriginIsolated}`);
    if (!crossOriginIsolated) {
      throw new Error('Expected window.crossOriginIsolated === true');
    }

    const hwInfo = await page.evaluate(() => ({
      hardwareConcurrency: navigator.hardwareConcurrency,
      badgeThreads: document.querySelector('[data-testid="badge-threads"]')?.textContent?.trim() ?? '',
      badgeCoi: document.querySelector('[data-testid="badge-coi"]')?.textContent?.trim() ?? '',
      zkDefault: document.querySelector('[data-testid="toggle-pq-zk"]')?.checked ?? false,
    }));
    console.log('Environment:', JSON.stringify(hwInfo));
    if (!hwInfo.zkDefault) {
      throw new Error('Expected PQ ZK toggle to be ON by default');
    }

    // 1. Tab 1: Private Token Transfer
    await page.click('[data-testid="tab-token"]');
    results.push(await runSide(page, 'token', 'v6', 'Chonk ZK: ON'));
    results.push(await runSide(page, 'token', 'pq', 'ZK ON'));

    // Toggle PQ ZK OFF, prove & tamper, then toggle back ON.
    await page.click('[data-testid="toggle-pq-zk"]');
    const zkOffChecked = await page.locator('[data-testid="toggle-pq-zk"]').isChecked();
    if (zkOffChecked) {
      throw new Error('Failed to toggle PQ ZK OFF');
    }
    results.push(await runSide(page, 'token', 'pq', 'ZK OFF'));

    await page.click('[data-testid="toggle-pq-zk"]');
    const zkBackOnChecked = await page.locator('[data-testid="toggle-pq-zk"]').isChecked();
    if (!zkBackOnChecked) {
      throw new Error('Failed to toggle PQ ZK back ON');
    }

    // 2. Tab 2: Ethereum Signature Claim
    await page.click('[data-testid="tab-eth_sig"]');
    results.push(await runSide(page, 'eth_sig', 'v6', 'Chonk ZK: ON'));
    results.push(await runSide(page, 'eth_sig', 'pq', 'ZK ON'));

    // 3. Tab 3: zkPassport Verification
    await page.click('[data-testid="tab-zkpassport"]');
    results.push(await runSide(page, 'zkpassport', 'v6', 'Chonk ZK: ON'));
    results.push(await runSide(page, 'zkpassport', 'pq', 'ZK ON'));

    // Verify Summary Comparison Table populates all 3 scenario rows (6 paths total).
    const summaryRows = await page.evaluate(() => {
      const table = document.querySelector('[data-testid="summary-table"]');
      if (!table) return [];
      return Array.from(table.querySelectorAll('tbody tr')).map((tr) => ({
        testId: tr.getAttribute('data-testid') ?? '',
        cells: Array.from(tr.querySelectorAll('td')).map((td) => td.textContent?.trim() ?? ''),
      }));
    });
    console.log('\n=== Summary Comparison Table ===');
    console.log(JSON.stringify(summaryRows, null, 2));

    if (summaryRows.length !== 3) {
      throw new Error(`Expected 3 scenario rows (6 paths) in summary table, got ${summaryRows.length}`);
    }
    for (const row of summaryRows) {
      if (row.cells.some((c) => !c || c === '—')) {
        throw new Error(`Summary row ${row.testId} has unpopulated cell(s): ${JSON.stringify(row.cells)}`);
      }
      // v6 Tamper is index 4, PQ Tamper is index 11
      if (row.cells[4] !== 'REJECTED' || row.cells[11] !== 'REJECTED') {
        throw new Error(
          `Summary row ${row.testId} tamper check failed: v6=${row.cells[4]}, pq=${row.cells[11]}`,
        );
      }
    }

    await page.screenshot({ path: SCREENSHOT_PATH, fullPage: true });
    console.log(`\nSaved screenshot to ${SCREENSHOT_PATH}`);

    const report = {
      verdict:
        blockedExternal.length === 0 &&
        failed404s.length === 0 &&
        consoleErrors.length === 0 &&
        pageErrors.length === 0 &&
        results.length === 7
          ? 'PASS'
          : 'FAIL',
      crossOriginIsolated,
      environment: hwInfo,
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

    if (report.verdict !== 'PASS') {
      process.exitCode = 1;
    }
  } finally {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    await cleanup();
  }
}

main().catch((err) => {
  console.error('E2E audit failed:', err);
  process.exit(1);
});
