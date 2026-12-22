import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';
import { nodePolyfills } from 'vite-plugin-node-polyfills';

const __dirname = dirname(fileURLToPath(import.meta.url));

const ISOLATION_HEADERS = {
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Cross-Origin-Resource-Policy': 'cross-origin',
};

/**
 * Resolves `vite-plugin-node-polyfills/shims/{buffer,global,process}` reliably
 * even for excluded or symlinked dependencies (aztec-v6 §18.4).
 */
function nodePolyfillShimResolver(): Plugin {
  const shims: Record<string, string> = {
    buffer: resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/buffer/dist/index.cjs'),
    global: resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/global/dist/index.cjs'),
    process: resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/process/dist/index.cjs'),
  };
  return {
    name: 'aztec-node-polyfill-shim-resolver',
    resolveId(id) {
      for (const [name, target] of Object.entries(shims)) {
        if (id === `vite-plugin-node-polyfills/shims/${name}` && existsSync(target)) {
          return target;
        }
      }
      return null;
    },
  };
}

/**
 * Copies Aztec runtime WASM & SQLite-OPFS worker helper files into `dist/assets/`
 * and serves them with the correct MIME type during `vite dev` / `vite preview`
 * (aztec-v6 §18.4).
 */
function extractInlineBarretenbergWasm(jsPath: string): Buffer | null {
  if (!existsSync(jsPath)) {
    return null;
  }
  const src = readFileSync(jsPath, 'utf8');
  const marker = 'data:application/gzip;base64,';
  const start = src.indexOf(marker);
  if (start === -1) {
    return null;
  }
  const b64Start = start + marker.length;
  const b64End = src.indexOf('"', b64Start);
  if (b64End === -1) {
    return null;
  }
  return Buffer.from(src.slice(b64Start, b64End), 'base64');
}

function aztecRuntimeAssetsPlugin(): Plugin {
  const singleThreadJs = resolve(
    __dirname,
    'node_modules/@aztec-foundation/bb.js/dest/browser/barretenberg_wasm/fetch_code/browser/barretenberg.js',
  );
  let cachedSingleThreadWasm: Buffer | null = null;
  const getSingleThreadWasm = () => {
    if (!cachedSingleThreadWasm) {
      cachedSingleThreadWasm = extractInlineBarretenbergWasm(singleThreadJs);
    }
    return cachedSingleThreadWasm;
  };

  const runtimeFiles = [
    {
      name: 'barretenberg-threads.wasm.gz',
      src: resolve(
        __dirname,
        'node_modules/@aztec-foundation/bb.js/dest/node/barretenberg_wasm/barretenberg-threads.wasm.gz',
      ),
      optional: false,
      contentType: 'application/gzip',
    },
    {
      name: 'barretenberg.wasm.gz',
      src: resolve(
        __dirname,
        'node_modules/@aztec-foundation/bb.js/dest/node/barretenberg_wasm/barretenberg.wasm.gz',
      ),
      optional: true,
      contentType: 'application/gzip',
    },
    {
      name: 'sqlite3.wasm',
      src: resolve(__dirname, 'node_modules/@aztec-labs/sqlite3mc-wasm/vendor/jswasm/sqlite3.wasm'),
      optional: false,
      contentType: 'application/wasm',
    },
    {
      name: 'sqlite3-opfs-async-proxy.js',
      src: resolve(
        __dirname,
        'node_modules/@aztec-labs/sqlite3mc-wasm/vendor/jswasm/sqlite3-opfs-async-proxy.js',
      ),
      optional: false,
      contentType: 'application/javascript',
    },
  ];

  return {
    name: 'aztec-runtime-assets',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const cleanUrl = req.url?.split('?')[0] ?? '';
        for (const f of runtimeFiles) {
          if (cleanUrl === `/assets/${f.name}`) {
            if (existsSync(f.src)) {
              res.setHeader('Content-Type', f.contentType);
              res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
              res.end(readFileSync(f.src));
              return;
            }
            if (f.name === 'barretenberg.wasm.gz') {
              const extracted = getSingleThreadWasm();
              if (extracted) {
                res.setHeader('Content-Type', f.contentType);
                res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
                res.end(extracted);
                return;
              }
            }
          }
        }
        next();
      });
    },
    writeBundle(options) {
      const outDir = options.dir ?? resolve(__dirname, 'dist');
      const assetsDir = resolve(outDir, 'assets');
      mkdirSync(assetsDir, { recursive: true });
      for (const f of runtimeFiles) {
        if (existsSync(f.src)) {
          copyFileSync(f.src, resolve(assetsDir, f.name));
        } else if (f.name === 'barretenberg.wasm.gz') {
          const extracted = getSingleThreadWasm();
          if (extracted) {
            writeFileSync(resolve(assetsDir, f.name), extracted);
          } else {
            console.warn('[aztec-runtime-assets] WARNING: could not extract barretenberg.wasm.gz');
          }
        } else if (!f.optional) {
          console.warn(`[aztec-runtime-assets] WARNING: missing expected runtime file ${f.src}`);
        }
      }
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [
    react(),
    nodePolyfillShimResolver(),
    nodePolyfills({
      include: ['buffer', 'process', 'util', 'stream', 'events', 'path', 'crypto'],
      globals: {
        Buffer: true,
        global: true,
        process: true,
      },
      protocolImports: true,
    }),
    aztecRuntimeAssetsPlugin(),
  ],
  define: {
    // aztec-v6 §18.4: getEnv() reads the whole process.env object in browser builds.
    'process.env': JSON.stringify({
      LOG_LEVEL: 'info',
    }),
  },
  server: {
    port: 4173,
    strictPort: true,
    headers: ISOLATION_HEADERS,
    fs: {
      allow: [__dirname],
    },
  },
  preview: {
    port: 4173,
    strictPort: true,
    headers: ISOLATION_HEADERS,
  },
  worker: {
    format: 'es',
  },
  resolve: {
    preserveSymlinks: true,
  },
  optimizeDeps: {
    exclude: [
      '@aztec-foundation/bb.js',
      '@aztec-foundation/noir-acvm_js',
      '@aztec-foundation/noir-noirc_abi',
      '@aztec-labs/kv-store/sqlite-opfs',
      '@aztec-labs/sqlite3mc-wasm',
    ],
    include: ['buffer', 'pako', 'msgpackr', 'comlink', 'idb-keyval', 'pino'],
  },
  build: {
    target: 'esnext',
    chunkSizeWarningLimit: 10000,
    rollupOptions: {
      onwarn(warning, warn) {
        // Suppress noisy pure-annotation warnings from third-party Aztec packages.
        if (warning.code === 'INVALID_ANNOTATION' && warning.id?.includes('node_modules')) {
          return;
        }
        warn(warning);
      },
    },
  },
});
