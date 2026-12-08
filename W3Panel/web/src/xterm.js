// xterm.js et son module d'ajustement (MIT, versions figées dans package.json), chargés
// seulement par la page Console (src/console.js) : leur feuille de style aussi.
import '@xterm/xterm/css/xterm.css';

export { Terminal } from '@xterm/xterm';
export { FitAddon } from '@xterm/addon-fit';
