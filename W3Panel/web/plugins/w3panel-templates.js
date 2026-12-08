// Plugin Vite « w3panel-templates » : recopie les gabarits gonja de web/templates dans
// <outDir>/templates, en remplaçant les balises {{ vite('src/…') }} par les balises
// <link>/<script> des fichiers produits par le build (noms à empreinte). Le binaire Go
// n'a ainsi aucun manifeste à lire. Les gabarits sont traités comme du texte : le moteur
// HTML de Vite ne comprend pas la syntaxe {% %} de gonja.
//
// Le build échoue si :
//   - un gabarit appelle vite() avec un point d'entrée inconnu ;
//   - un gabarit référence par asset('…') un fichier absent de public/.
//
// Il écrit aussi <outDir>/build.json : empreinte des sources de web/ (voir sourceDigest),
// que les tests Go recalculent pour refuser un front périmé.

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';

// Point d'entrée : {{ vite('src/main.js') }} ou {{ vite("src/main.js") }}.
const VITE_TAG = /\{\{-?\s*vite\(\s*(['"])([^'"]+)\1\s*\)\s*-?\}\}/g;
// Ressource statique littérale : asset('/assets/…') ou asset('assets/…').
const ASSET_CALL = /asset\(\s*(['"])([^'"~]+)\1\s*\)/g;

// Dossiers et fichiers ignorés par l'empreinte et la copie.
const SKIP = new Set(['node_modules']);

function walk(dir, base = dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, base, out);
    else out.push(relative(base, p).split(sep).join('/'));
  }
  return out;
}

// Ordre des octets UTF-8, comme sort.Strings de Go.
function byteSort(a, b) {
  return Buffer.compare(Buffer.from(a), Buffer.from(b));
}

// sourceDigest : SHA-256 de « chemin\0sha256(contenu)\n » pour chaque fichier de root
// (sans node_modules), triés par chemin. Même calcul dans internal/frontend (Go).
export function sourceDigest(root) {
  const h = createHash('sha256');
  for (const rel of walk(root).sort(byteSort)) {
    const sum = createHash('sha256').update(readFileSync(join(root, rel))).digest('hex');
    h.update(`${rel}\0${sum}\n`);
  }
  return h.digest('hex');
}

// tags : balises HTML d'un point d'entrée (CSS d'abord, puis le module).
function tags(entry, base) {
  const css = entry.css.map((f) => `<link rel="stylesheet" href="${base}${f}">`);
  return [...css, `<script type="module" src="${base}${entry.file}"></script>`].join('');
}

// renderTemplate : remplace les vite() et contrôle les asset() d'un gabarit.
export function renderTemplate(source, name, { entries, base, publicDir }) {
  const errors = [];
  const out = source.replace(VITE_TAG, (_, _q, id) => {
    const entry = entries.get(id);
    if (!entry) {
      errors.push(`${name} : vite('${id}') ne correspond à aucun point d'entrée (${[...entries.keys()].join(', ')})`);
      return '';
    }
    return tags(entry, base);
  });
  for (const m of source.matchAll(ASSET_CALL)) {
    const rel = m[2].replace(/^\/+/, '').split('?')[0];
    if (!existsSync(join(publicDir, rel))) errors.push(`${name} : asset('${m[2]}') introuvable dans public/`);
  }
  return { out, errors };
}

// collectEntries : point d'entrée source → fichiers produits, depuis le bundle Rollup.
export function collectEntries(bundle, root) {
  const entries = new Map();
  for (const chunk of Object.values(bundle)) {
    if (chunk.type !== 'chunk' || !chunk.isEntry || !chunk.facadeModuleId) continue;
    const id = relative(root, chunk.facadeModuleId).split(sep).join('/');
    entries.set(id, { file: chunk.fileName, css: [...(chunk.viteMetadata?.importedCss ?? [])] });
  }
  return entries;
}

export default function w3panelTemplates({ templatesDir = 'templates', outDir, sourceRoot } = {}) {
  let config;
  let entries = new Map();
  return {
    name: 'w3panel-templates',
    apply: 'build',
    configResolved(c) {
      config = c;
    },
    buildStart() {
      // emptyOutDir est désactivé (outDir hors de web/) : on vide nous-mêmes ce que le
      // build produit, sans toucher aux fichiers .keep versionnés (go:embed en a besoin).
      for (const sub of ['templates', 'assets']) {
        const dir = join(outDir, sub);
        if (!existsSync(dir)) continue;
        for (const name of readdirSync(dir)) {
          if (name !== '.keep') rmSync(join(dir, name), { recursive: true, force: true });
        }
      }
      rmSync(join(outDir, 'build.json'), { force: true });
    },
    generateBundle(_opts, bundle) {
      entries = collectEntries(bundle, config.root);
    },
    closeBundle() {
      const src = join(config.root, templatesDir);
      const errors = [];
      let count = 0;
      for (const rel of walk(src).sort(byteSort)) {
        const { out, errors: errs } = renderTemplate(readFileSync(join(src, rel), 'utf8'), rel, {
          entries,
          base: config.base,
          publicDir: config.publicDir,
        });
        errors.push(...errs);
        const dest = join(outDir, 'templates', rel);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, out);
        count++;
      }
      if (errors.length) {
        throw new Error(`gabarits invalides :\n  ${errors.join('\n  ')}`);
      }
      const stamp = { sources: sourceDigest(sourceRoot ?? config.root), templates: count, entries: Object.fromEntries(entries) };
      writeFileSync(join(outDir, 'build.json'), JSON.stringify(stamp, null, 2) + '\n');
    },
  };
}
