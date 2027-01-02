<?php
/**
 * Point d'entrée d'Adminer pour W3Panel (/usr/share/w3panel/adminer/index.php).
 *
 * Servi uniquement par le panneau, en FastCGI (internal/adminer), derrière sa connexion.
 * Le panneau pose dans les paramètres FastCGI de chaque requête :
 *   W3PANEL_ADMINER_DRIVER    pilote du serveur autorisé : « server » (MySQL, MariaDB) ou
 *                                « pgsql » (PostgreSQL, G-052), toujours ;
 *   W3PANEL_ADMINER_SERVER    serveur SQL autorisé (hôte:port), toujours ;
 *   W3PANEL_ADMINER_CONNECT   socket Unix du serveur de la machine, joint à la place de
 *                                « hôte:port » (G-508) ; absent pour les autres serveurs ;
 *   W3PANEL_ADMINER_USER,     identifiants de l'utilisateur SQL choisi dans le panneau
 *   W3PANEL_ADMINER_PASSWORD, (« Manage »), seulement en connexion automatique.
 *   W3PANEL_ADMINER_DB
 * Le navigateur ne peut pas les forger : ses en-têtes arrivent préfixés par HTTP_.
 *
 * Bases SQLite liées : le même fichier sert aussi l'Adminer SQLite d'un site
 * (w3panel-adminer-sqlite@<compte>, sous le compte du site, confiné à son dossier). Son
 * pool pose W3PANEL_ADMINER_SQLITE=1 dans l'environnement du processus ; là seulement, le
 * pilote « sqlite » est admis, avec DRIVER=sqlite, SERVER vide, USER=compte du site et
 * DB=chemin absolu de la base liée choisie dans le panneau. Ailleurs, SQLite reste refusé.
 *
 * Règles :
 *  - Adminer ne joint que le serveur autorisé, quel que soit le formulaire ou l'URL, et avec
 *    son seul pilote : toute autre clé de pilote dans l'URL est refusée (le build complet
 *    contient aussi SQLite, qui ouvrirait des fichiers locaux), le pilote d'un formulaire
 *    envoyé est réécrit ;
 *  - en connexion automatique, le mot de passe n'est jamais écrit dans la session PHP :
 *    un marqueur vide y signale l'utilisateur, credentials() fournit le vrai mot de passe ;
 *  - signatures sans types : le build compilé d'Adminer n'en a pas (PHP refuse une
 *    surcharge plus typée que la méthode parente) ;
 *  - aucune requête vers adminer.org (contrôle de version, don), pas de connexion
 *    « permanente » (clé écrite sur disque).
 */

$w3panel = [];
foreach (['driver', 'server', 'connect', 'user', 'password', 'db'] as $w3panelKey) {
	$w3panelName = 'W3PANEL_ADMINER_' . strtoupper($w3panelKey);
	$w3panel[$w3panelKey] = (string) ($_SERVER[$w3panelName] ?? '');
	unset($_SERVER[$w3panelName], $_ENV[$w3panelName]);
}
unset($w3panelKey, $w3panelName);
if ($w3panel['connect'] === '') {
	$w3panel['connect'] = $w3panel['server'];
}

// Variable du pool (environnement du processus), que les paramètres FastCGI ne remplacent pas.
$w3panelSQLite = getenv('W3PANEL_ADMINER_SQLITE', true) === '1';
if ($w3panelSQLite) {
	if ($w3panel['driver'] !== 'sqlite' || $w3panel['server'] !== '' || $w3panel['user'] === '' || $w3panel['db'] === '') {
		http_response_code(403);
		exit;
	}
} elseif ($w3panel['server'] === '' || !in_array($w3panel['driver'], ['server', 'pgsql'], true)) {
	// Appel direct de PHP-FPM, hors du panneau, ou pilote inconnu.
	http_response_code(403);
	exit;
}

// Un seul pilote : celui du serveur autorisé. Clés de pilote d'Adminer (cœur et extensions).
foreach (['server', 'pgsql', 'sqlite', 'sqlite2', 'mssql', 'oracle', 'mongo', 'elastic', 'clickhouse', 'firebird', 'simpledb', 'imap', 'igdb'] as $w3panelKey) {
	if ($w3panelKey !== $w3panel['driver'] && isset($_GET[$w3panelKey])) {
		http_response_code(403);
		exit;
	}
}
unset($w3panelKey);
if (isset($_POST['auth']) && is_array($_POST['auth'])) {
	$_POST['auth']['driver'] = $w3panel['driver'];
}
if ($w3panelSQLite) {
	// Seule la base liée : pas d'autre fichier (« db »), ni création, renommage ou suppression
	// de fichier (« database »). Sans base choisie, retour sur la base liée.
	if (isset($_GET['database']) || (isset($_GET['db']) && $_GET['db'] !== $w3panel['db'])) {
		http_response_code(403);
		exit;
	}
	if (isset($_GET['sqlite']) && !isset($_GET['db']) && !isset($_POST['logout'])) {
		header('Location: ?' . http_build_query(['sqlite' => '', 'username' => $w3panel['user'], 'db' => $w3panel['db']]), true, 302);
		exit;
	}
}

/** Connexion automatique : l'URL vise l'utilisateur transmis par le panneau. */
function w3panel_auto(): bool {
	global $w3panel;
	return $w3panel['user'] !== ''
		&& isset($_GET['username']) && $_GET['username'] === $w3panel['user']
		&& (string) ($_GET[$w3panel['driver']] ?? '') === $w3panel['server'];
}

function adminer_object() {
	global $w3panel;

	if (w3panel_auto()) {
		// Marqueur vide (pilote du serveur autorisé) : Adminer tente alors la connexion, avec
		// le mot de passe fourni par credentials().
		$_SESSION['pwds'][$w3panel['driver']][$w3panel['server']][$w3panel['user']] = '';
	}

	class W3PanelAdminer extends Adminer\Adminer {
		function name() {
			return 'Adminer';
		}

		function credentials() {
			global $w3panel;
			if (w3panel_auto()) {
				return [$w3panel['connect'], $w3panel['user'], $w3panel['password']];
			}
			return [$w3panel['connect'], (string) ($_GET['username'] ?? ''), (string) Adminer\get_password()];
		}

		function login($login, $password) {
			if (w3panel_auto()) {
				return true; // connexion déjà établie avec les identifiants du panneau
			}
			return parent::login($login, $password);
		}

		function serverName($server) {
			global $w3panel;
			if ($w3panel['driver'] === 'sqlite') {
				return Adminer\h(basename($w3panel['db']));
			}
			return Adminer\h($w3panel['server']);
		}

		function permanentLogin($create = false) {
			return '';
		}

		function verifyVersion() {
			return false;
		}

		function donation() {
			return '';
		}

		function loginFormField($name, $heading, $value) {
			global $w3panel;
			if ($name === 'driver') {
				return "<input type='hidden' name='auth[driver]' value='" . Adminer\h($w3panel['driver']) . "'>\n";
			}
			if ($name === 'server') {
				$server = Adminer\h($w3panel['server']);
				return $heading . $server . "<input type='hidden' name='auth[server]' value='$server'>\n";
			}
			return parent::loginFormField($name, $heading, $value);
		}

		function loginForm() {
			ob_start();
			parent::loginForm();
			// Pas de connexion permanente : case retirée.
			echo preg_replace("~<label[^>]*><input type='checkbox' name='auth\\[permanent\\]'.*?</label>~s", '', ob_get_clean());
		}
	}

	return new W3PanelAdminer();
}

include __DIR__ . '/adminer.php';
