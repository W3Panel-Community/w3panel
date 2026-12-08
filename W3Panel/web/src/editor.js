// Éditeur de code (Ace, BSD) chargé à la demande : <div data-code-editor="idTextarea"
// data-mode="nginx">. La zone de texte reste la source du formulaire : l'éditeur la remplace
// à l'écran et la met à jour à chaque modification (sans JS, elle reste utilisable).
// CSP : useStrictCSP (aucune feuille injectée), CSS d'Ace et des thèmes importées ici.

import ace from 'ace-builds/src-noconflict/ace';
import 'ace-builds/src-noconflict/mode-nginx';
import 'ace-builds/src-noconflict/mode-php';
import 'ace-builds/src-noconflict/mode-javascript';
import 'ace-builds/src-noconflict/mode-typescript';
import 'ace-builds/src-noconflict/mode-json';
import 'ace-builds/src-noconflict/mode-css';
import 'ace-builds/src-noconflict/mode-scss';
import 'ace-builds/src-noconflict/mode-html';
import 'ace-builds/src-noconflict/mode-twig';
import 'ace-builds/src-noconflict/mode-xml';
import 'ace-builds/src-noconflict/mode-yaml';
import 'ace-builds/src-noconflict/mode-sh';
import 'ace-builds/src-noconflict/mode-python';
import 'ace-builds/src-noconflict/mode-markdown';
import 'ace-builds/src-noconflict/mode-sql';
import 'ace-builds/src-noconflict/mode-ini';
import 'ace-builds/src-noconflict/mode-apache_conf';
import 'ace-builds/src-noconflict/mode-text';
import 'ace-builds/src-noconflict/theme-github_light_default';
import 'ace-builds/src-noconflict/theme-github_dark';
import 'ace-builds/css/ace.css';
import 'ace-builds/css/theme/github_light_default.css';
import 'ace-builds/css/theme/github_dark.css';

ace.config.set('useStrictCSP', true);

export function installEditors(doc) {
  const dark = doc.documentElement.classList.contains('dark');
  for (const el of doc.querySelectorAll('[data-code-editor]')) {
    const textarea = doc.getElementById(el.dataset.codeEditor);
    if (!textarea) continue;
    // useWorker avant mode : le mode lance sinon un worker « blob: », bloqué par le CSP.
    const editor = ace.edit(el, {
      useWorker: false,
      value: textarea.value,
      mode: `ace/mode/${el.dataset.mode || 'text'}`,
      theme: dark ? 'ace/theme/github_dark' : 'ace/theme/github_light_default',
      fontSize: 13,
      showPrintMargin: false,
      tabSize: 4,
      readOnly: textarea.readOnly,
    });
    editor.session.on('change', () => {
      textarea.value = editor.getValue();
    });
    textarea.hidden = true;
    el.hidden = false;
  }
}

// createEditor : éditeur autonome (gestionnaire de fichiers) ; mode Ace (« php », « json »…).
export function createEditor(el, value, mode) {
  const dark = el.ownerDocument.documentElement.classList.contains('dark');
  return ace.edit(el, {
    useWorker: false,
    value,
    mode: `ace/mode/${mode || 'text'}`,
    theme: dark ? 'ace/theme/github_dark' : 'ace/theme/github_light_default',
    fontSize: 13,
    showPrintMargin: false,
    tabSize: 4,
  });
}
