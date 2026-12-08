# Console d'un site

La console ouvre un terminal Bash dans le navigateur, sous le **compte Linux du site**, jamais en root. Elle sert aux commandes d'un site : `php spark`, `composer install`, `npm install`, `git pull`, un script d'installation… C'est un module compilé dans le panneau, désactivé par défaut. Décisions : G-349 à G-354 dans `doc_decisions.md`.

## 1. Mise en service

1. **Modules** : activer « Console » (programmes exigés : `systemd-run` et `bash`, présents sur Debian 13 et Ubuntu 26.04).
2. Même page, dans la carte du module Console : ouvrir l'accordéon **« Sites: 0 of N »**, cocher chaque site concerné, puis **Save**. Aucun site n'est coché par défaut, y compris à sa création.
3. L'onglet **Console** paraît alors sur ces sites, pour quiconque a accès au site : administrateur, gestionnaire de sites et client.

Sans la case, l'onglet est caché à tous, administrateur compris, et la page répond 404. Décocher un site ferme ses sessions ouvertes en une minute au plus.

En ligne de commande (root) : `wpanelctl module:enable --name=console`, puis `wpanelctl module:site:enable --name=console --domainName=…` (aussi `module:site:disable` et `module:site:list`). Il n'y a pas de console par l'API ni par `wpanelctl`.

## 2. Utilisation

- La page ne lance rien : le terminal s'ouvre au clic sur **Open the console**.
- Le terminal démarre dans la racine web du site (`/home/<compte>/htdocs/<racine>`), ou dans le dossier personnel si la racine n'existe plus. Le répertoire courant s'affiche dans l'en-tête et suit les `cd`.
- **Boutons** :
  - Ctrl+C interrompt la commande en cours, comme la touche ;
  - Clear efface l'écran ;
  - Copy copie la sélection, ou tout le terminal sans sélection ;
  - Full screen.
- **Mobile** : une rangée Échap, Tab, Ctrl et flèches s'affiche sous le terminal. Ctrl s'applique à la touche suivante (Ctrl puis `c`).
- **`php`** est la version PHP du site. En SSH, c'est la version par défaut du serveur.
- **`composer`** est celui de la distribution (G-386). Il tourne avec le PHP par défaut du serveur, pas avec celui du site (L381) : pour un site sur une version plus ancienne, régler `"config": {"platform": {"php": "8.1"}}` dans `composer.json`, ou lancer `php /usr/bin/composer …`.
- **`node`, `npm` et `npx`** viennent de nvm (`~/.nvm`) : sur un site Node.js, et sur un site PHP dont la carte **Node.js** des réglages porte une version (G-387). Vite et les autres outils de construction s'installent ensuite dans le projet (`npm install`, puis `npx vite build`).
- `~/bin` est en tête du `PATH`.
- La console ne dépend pas du réglage SSH/SFTP du site : elle marche même si l'accès SSH est fermé.
- **Historique** : comme en SSH, bash garde l'historique des commandes dans `~/.bash_history` du site. Le panneau, lui, n'enregistre ni frappes ni sorties.

## 3. Fin d'une session

Une session prend fin, et tout ce qu'elle a lancé est arrêté, `nohup` compris, dans ces cas :

- `exit` ou Ctrl+D ;
- **fermeture ou rechargement de l'onglet** : une commande longue est alors interrompue ;
- inactivité (ni frappe ni sortie, 30 min par défaut) ou durée maximale (8 h par défaut) ;
- fermeture depuis le tableau « Open sessions » de la page : par l'administrateur pour toute session, par un utilisateur pour les siennes ;
- droit retiré, vu en 60 s au plus : déconnexion du panneau, compte désactivé, accès au site retiré, case décochée, module désactivé, site supprimé ;
- redémarrage ou mise à jour du panneau.

Pour une tâche longue ou régulière, utiliser l'onglet Cron Jobs.

## 4. Limites et réglages

**Modules > Console** (administrateur seulement) :

| Réglage | Défaut | Bornes |
|---|---|---|
| Sessions ouvertes sur un site | 2 | 1 à 10 |
| Sessions ouvertes par un utilisateur du panneau | 4 | 1 à 20 |
| Sessions ouvertes sur le serveur | 20 | 1 à 200 |
| Inactivité avant la fin (minutes) | 30 | 1 à 1440 |
| Durée maximale (heures) | 8 | 1 à 24 |

Une session déjà ouverte garde les limites lues à son ouverture.

Une session de trop sur un site est refusée, avec la liste des sessions ouvertes : qui et depuis quand. Les autres limites ne se règlent pas :

- le débit vers le navigateur est de 1 Mio/s : au-delà, la commande est ralentie, pas coupée ;
- la page découpe la saisie en morceaux de 16 Kio, si bien qu'un gros collage passe. Une trame de plus de 64 Kio, que la page n'envoie jamais, ferme la session.

## 5. Sécurité

- **Compte et ressources** : la session tourne sous l'uid du site, dans sa tranche de ressources (limites de CPU, de mémoire et de processus) et sous son quota de disque.
- **Lancement** : le panneau passe par `w3panel-root module console open`, qui contrôle le compte, puis lance bash dans une unité systemd transitoire confinée (`w3panel-console-<compte>-<session>`). Aucun shell n'est jamais lancé en root.
- **Confinement**, plus strict que SSH :
  - `sudo`, `su` et les programmes setuid sont refusés, sans aucune capacité ;
  - le système est en lecture seule sauf le dossier du site, et `/tmp` est privé ;
  - `/home` ne montre que le dossier du site ;
  - les processus des autres comptes sont invisibles ;
  - pas d'espace de noms (`unshare`), seulement les périphériques de base dans `/dev`, ni journal du noyau, ni horloge, ni nom d'hôte.
- **Ce qui reste joignable** : les sockets de MariaDB et de PostgreSQL, et le réseau sortant (dépôts Git, Composer, npm). Le service de métadonnées de l'hébergeur (`169.254.169.254`) est bloqué (G-375).
- **Accès au WebSocket** : il exige la session du panneau, un jeton propre à la page et une page de même origine. Les droits sont refaits à chaque ouverture, puis relus toutes les 60 s.
- **Journal d'activité** : `CONSOLE_OPEN` (site, compte, session, adresse IP), `CONSOLE_CLOSE` (motif, durée), `CONSOLE_KILL` (fermeture depuis la page) et `CONSOLE_SETTINGS`. Ni frappes ni sorties.
- **Effets du confinement**, à connaître :
  - `crontab`, `ping`, `passwd` et tout programme setuid échouent ;
  - un outil qui crée des espaces de noms échoue aussi (par exemple le bac à sable d'un navigateur sans interface lancé par npm).

## 6. À savoir

- **CSP de la page** : la page Console permet, pour elle seule, un nonce de style propre à chaque réponse, car le terminal (xterm.js, licence MIT) insère ses propres styles. Les scripts restent limités au panneau. Les avis de licence sont livrés dans `/usr/share/doc/w3panel/licenses/`.
- **Session interrompue** : une coupure du réseau ou une mise en veille du navigateur ferme la session ; il n'y a pas de reprise.
- **Changer le dossier de départ** : il suit la racine web du site, réglée dans l'onglet Settings.
