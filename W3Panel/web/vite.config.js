// Compilation du front de W3Panel (décision G-038, docs/doc_architecture.md).
//
//   web/src/main.js, web/src/app.css  → internal/frontend/dist/assets/build/*-<empreinte>.*
//   web/public/assets/…               → internal/frontend/dist/assets/… (recopié tel quel)
//   web/templates/…                   → internal/frontend/dist/templates/… (plugin w3panel-templates)
//
// Le binaire Go intègre internal/frontend/dist (go:embed) : `npm run build` passe
// toujours avant `go build` (voir le Makefile et packaging/build-deb.sh).

import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';
import w3panelTemplates from './plugins/w3panel-templates.js';

const root = fileURLToPath(new URL('.', import.meta.url));
const outDir = fileURLToPath(new URL('../internal/frontend/dist', import.meta.url));

export default defineConfig({
  root,
  base: '/',
  publicDir: 'public',
  plugins: [tailwindcss(), w3panelTemplates({ outDir, sourceRoot: root })],
  build: {
    outDir,
    // Hors de web/ : vidé par le plugin, qui conserve les .keep versionnés.
    emptyOutDir: false,
    assetsDir: 'assets/build',
    manifest: false,
    // Aucune ressource en data: (CSP : img-src/font-src 'self').
    assetsInlineLimit: 0,
    sourcemap: false,
    rollupOptions: {
      input: { main: fileURLToPath(new URL('./src/main.js', import.meta.url)) },
    },
  },
});
