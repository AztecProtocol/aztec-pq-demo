import { createReadStream, existsSync, readdirSync, statSync } from 'node:fs';
import http from 'node:http';
import { homedir } from 'node:os';
import { createRequire } from 'node:module';
import { dirname, extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const WEB_DIR = resolve(__dirname, '..');
const DIST_DIR = resolve(WEB_DIR, 'dist');
const MOUNT = '/aztec-pq-demo';
const HOST = '127.0.0.1';
const PORT = 4181;
const BASE_URL = `http://${HOST}:${PORT}${MOUNT}/`;
const PROVE_TIMEOUT_MS = 10 * 60 * 1000;
const TAMPER_TIMEOUT_MS = 2 * 60 * 1000;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.dat': 'application/octet-stream',
};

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
    const d = chromium.executablePath();
    if (d && existsSync(d)) return d;
  } catch {
    // fallback below
  }
  for (const root of ['/opt/ms-playwright', resolve(homedir(), '.cache/ms-playwright')]) {
    if (!existsSync(root)) continue;
    const dirs = readdirSync(root).filter((d) => d.startsWith('chromium-')).sort().reverse();
    for (const dir of dirs) {
      const c = resolve(root, dir, 'chrome-linux64/chrome');
      if (existsSync(c)) return c;
    }
    const shellDirs = readdirSync(root).filter((d) => d.startsWith('chromium_headless_shell-')).sort().reverse();
    for (const dir of shellDirs) {
      const c = resolve(root, dir, 'chrome-headless-shell-linux64/chrome-headless-shell');
      if (existsSync(c)) return c;
    }
  }
  return undefined;
}

function isAllowedUrl(rawUrl) {
  if (rawUrl.startsWith('data:') || rawUrl.startsWith('blob:') || rawUrl.startsWith('about:')) {
    return true;
  }
  try {
    const p = new URL(rawUrl);
    return p.hostname === '127.0.0.1' || p.hostname === 'localhost';
  } catch {
    return false;
  }
}

function startStaticServer() {
  // Intentionally ZERO COOP/COEP/CORP headers — mirrors GitHub Pages exactly.
  const server = http.createServer((req, res) => {
    const rawPath = (req.url || '/').split('?')[0];
    if (rawPath === MOUNT) {
      res.writeHead(301, { Location: `${MOUNT}/` });
      res.end();
      return;
    }
    if (!rawPath.startsWith(`${MOUNT}/`)) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end(`Not mounted: ${rawPath}`);
      return;
    }
    let rel = decodeURIComponent(rawPath.slice(MOUNT.length + 1));
    if (!rel || rel.endsWith('/')) rel += 'index.html';
    const filePath = resolve(join(DIST_DIR, rel));
    if (!filePath.startsWith(DIST_DIR) || !existsSync(filePath) || statSync(filePath).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end(`Not found: ${rel}`);
      return;
    }
    const mime = MIME[extname(filePath).toLowerCase()] || 'application/octet-stream';
    const st = statSync(filePath);
    res.writeHead(200, {
      'Content-Type': mime,
      'Content-Length': st.size,
      'Cache-Control': 'no-cache',
    });
    createReadStream(filePath).pipe(res);
  });
  return new Promise((resolveStart, rejectStart) => {
    server.once('error', rejectStart);
    server.listen(PORT, HOST, () => resolveStart(server));
  });
}

async function waitForProveDone(page, side, label) {
  const statusSel = `[data-testid="status-${side}"]`;
  const btnProveSel = `[data-testid="btn-prove-${side}"]`;
  const start = Date.now();
  let lastStatus = '';
  let sawBusy = false;
  while (Date.now() - start < PROVE_TIMEOUT_MS) {
    const st = await page.evaluate(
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
    if (st.busy || (st.phase && st.phase !== 'idle' && st.phase !== 'verified')) sawBusy = true;
    if (st.text && st.text !== lastStatus) {
      lastStatus = st.text;
      console.log(`  [${label}] (${((Date.now() - start) / 1000).toFixed(1)}s) ${st.phase}: ${st.text}`);
    }
    if (st.phase === 'error') throw new Error(`${label} worker error: ${st.text}`);
    if (st.phase === 'verified' && !st.busy && sawBusy) return Date.now() - start;
    await page.waitForTimeout(300);
  }
  throw new Error(`${label} timed out`);
}

async function waitForTamperRejected(page, side, label) {
  const badgeSel = `[data-testid="tamper-badge-${side}"]`;
  const statusSel = `[data-testid="status-${side}"]`;
  const start = Date.now();
  while (Date.now() - start < TAMPER_TIMEOUT_MS) {
    const st = await page.evaluate(
      ({ badgeSel, statusSel }) => ({
        phase: document.querySelector(statusSel)?.getAttribute('data-phase') ?? '',
        statusText: document.querySelector(statusSel)?.textContent?.trim() ?? '',
        badge: document.querySelector(badgeSel)?.textContent?.trim() ?? '',
      }),
      { badgeSel, statusSel },
    );
    if (st.phase === 'error') throw new Error(`${label} tamper error: ${st.statusText}`);
    if (st.badge) {
      if (st.badge !== 'REJECTED') throw new Error(`${label} tamper unexpected badge: ${st.badge}`);
      return;
    }
    await page.waitForTimeout(250);
  }
  throw new Error(`${label} tamper timed out`);
}

async function main() {
  const { chromium } = loadPlaywright();
  const blockedExternal = [];
  const failedHttp = [];
  const consoleErrors = [];
  const pageErrors = [];

  const server = await startStaticServer();
  let browser = null;
  try {
    console.log(`Serving web/dist strictly at ${BASE_URL} (zero COOP/COEP/CORP headers)...`);
    const executablePath = findChromiumExecutable(chromium);
    browser = await chromium.launch({ headless: true, executablePath });
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
    const page = await context.newPage();

    await page.route('**/*', async (route) => {
      const u = route.request().url();
      if (!isAllowedUrl(u)) {
        blockedExternal.push(u);
        console.error(`[BLOCKED EXTERNAL] ${u}`);
        await route.abort('blockedbyclient');
        return;
      }
      await route.continue();
    });
    page.on('response', (res) => {
      if (res.status() >= 400) {
        const entry = `${res.status()} ${res.url()}`;
        failedHttp.push(entry);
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

    await page.goto(BASE_URL, { waitUntil: 'load' });
    // Wait for coi-serviceworker.js to install, reload once, and achieve crossOriginIsolated === true.
    await page.waitForFunction(() => Boolean(window.crossOriginIsolated), null, { timeout: 20000 });
    await page.waitForSelector('[data-testid="tab-token"]', { timeout: 20000 });
    const isolated = await page.evaluate(() => Boolean(window.crossOriginIsolated));
    console.log(`crossOriginIsolated (via coi-serviceworker.js) = ${isolated}`);

    await page.click('[data-testid="tab-token"]');
    await page.click('[data-testid="btn-prove-v6"]');
    const v6Wall = await waitForProveDone(page, 'v6', 'gh-pages-sim token/v6');
    const v6ProveText = await page.textContent('[data-testid="v6-prove-ms"]');
    await page.click('[data-testid="btn-tamper-v6"]');
    await waitForTamperRejected(page, 'v6', 'gh-pages-sim token/v6');

    await page.click('[data-testid="btn-prove-pq"]');
    const pqWall = await waitForProveDone(page, 'pq', 'gh-pages-sim token/pq');
    const pqProveText = await page.textContent('[data-testid="pq-prove-ms"]');
    await page.click('[data-testid="btn-tamper-pq"]');
    await waitForTamperRejected(page, 'pq', 'gh-pages-sim token/pq');

    const report = {
      verdict:
        isolated &&
        blockedExternal.length === 0 &&
        failedHttp.length === 0 &&
        consoleErrors.length === 0 &&
        pageErrors.length === 0
          ? 'PASS'
          : 'FAIL',
      isolated,
      v6ProveText: v6ProveText?.trim(),
      v6WallMs: v6Wall,
      pqProveText: pqProveText?.trim(),
      pqWallMs: pqWall,
      blockedExternal,
      failedHttp,
      consoleErrors,
      pageErrors,
    };
    console.log('\n=== GH_PAGES_SIM_REPORT_JSON ===');
    console.log(JSON.stringify(report, null, 2));
    if (report.verdict !== 'PASS') process.exitCode = 1;
  } finally {
    await browser?.close().catch(() => {});
    server.close();
  }
}

main().catch((err) => {
  console.error('GH Pages sim failed:', err);
  process.exit(1);
});
