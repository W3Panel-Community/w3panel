// Point d'entrée du front (gabarits : {{ vite('src/main.js') }}).
//
// Alpine en version CSP : aucune évaluation de code (pas de 'unsafe-eval'), les
// composants sont déclarés ici par Alpine.data() et les gabarits n'appellent que leurs
// propriétés et méthodes. Flowbite pilote ses composants (menus déroulants, tiroir de
// navigation) par attributs data-* ; un élément n'est piloté que par l'un des deux.
// Les comportements transverses (confirmation, copie, thème…) sont des écouteurs
// délégués sur des attributs data-* : aucun script ni gestionnaire on* dans les pages
// (CSP script-src 'self').

import './app.css';
import 'flowbite';
import Alpine from '@alpinejs/csp';
import { installBehaviors } from './behaviors.js';
import { fileManager } from './filemanager.js';

installBehaviors(document);

// Aide à la saisie des domaines (liste des suffixes publics) : module séparé.
if (document.querySelector('[data-domain-helper]')) {
  import('./domain.js').then(({ installDomainHelpers }) => installDomainHelpers(document));
}

// Éditeur de code (vhost) : module séparé (Ace).
if (document.querySelector('[data-code-editor]')) {
  import('./editor.js').then(({ installEditors }) => installEditors(document));
}

// Journaux d'un site : module séparé.
if (document.querySelector('[data-logs]')) {
  import('./logs.js').then(({ installLogs }) => installLogs(document));
}

// Journaux structurés (administration, onglet Logs d'un site) : module séparé.
if (document.querySelector('[data-log-viewer]')) {
  import('./logviewer.js').then(({ installLogViewer }) => installLogViewer(document));
}

// Services de l'instance : redémarrage sans rechargement (G-055).
if (document.querySelector('[data-service-restart]')) {
  import('./services.js').then(({ installServices }) => installServices(document));
}

// Réglages > PHP : installation et retrait des versions en tâche de fond (G-056).
if (document.querySelector('[data-php-versions]')) {
  import('./phpversions.js').then(({ installPHPVersions }) => installPHPVersions(document));
}

// Paramètres > Applications : suivi d'une mise à jour lancée par le panneau (lot M3).
if (document.querySelector('[data-app-operations][data-job-running]')) {
  import('./applications.js').then(({ installApplications }) => installApplications(document));
}

// Serveurs de bases de données : installation de PostgreSQL en tâche de fond (G-064).
if (document.querySelector('[data-pg-install]')) {
  import('./postgresql.js').then(({ installPostgreSQL }) => installPostgreSQL(document));
}

// Sauvegarde distante : clé du serveur SFTP, suivi d'une restauration (G-067).
if (document.querySelector('[data-host-key], [data-restore-job]')) {
  import('./remotebackup.js').then(({ installRemoteBackup }) => installRemoteBackup(document));
}

// Actions personnalisées d'un site : suivi automatique d'un lancement en cours (G-409).
if (document.querySelector('dialog[data-site-action-dialog] [data-site-action-state="running"]')) {
  import('./siteaction.js').then(({ installSiteActions }) => installSiteActions(document));
}

// Tâche d'un module externe en cours : suivi de l'avancement (lot O4).
if (document.querySelector('[data-module-job="running"]')) {
  import('./modulejob.js').then(({ installModuleJobs }) => installModuleJobs(document));
}

// Onglet Databases d'un site : explorateur de la fenêtre « Link SQLite3 database ».
if (document.querySelector('[data-sqlite-picker]')) {
  import('./sqlitepicker.js').then(({ installSQLitePicker }) => installSQLitePicker(document));
}

// Console d'un site (module Console, G-353) : module séparé, xterm.js chargé à l'ouverture.
if (document.querySelector('[data-console]')) {
  import('./console.js').then(({ installConsole }) => installConsole(document));
}

// Graphiques : module séparé (Chart.js), chargé seulement s'il y en a sur la page.
if (document.querySelector('[data-chart]')) {
  import('./charts.js').then(({ renderCharts }) => renderCharts(document));
}

// Composants Alpine (déclarés ici : version CSP, aucune expression évaluée dans le HTML).
Alpine.data('fileManager', fileManager);

window.Alpine = Alpine;
Alpine.start();
