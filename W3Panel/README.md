# W3Panel

W3Panel (paquet Debian, programmes, services, chemins et module Go `w3panel`, compte `wpanel` ; serveurs installés avant la 0.40.0 : `docs/fr/installation/doc_installation.md`) est un panneau d'hébergement web écrit en Go : panneau web servi directement en HTTPS, CLI `wpanelctl`, gestionnaire de fichiers, gestion des bases par Adminer, servie par le panneau.

État (version 0.65.1, 2 janv. 2027) : panneau web (116 routes, dont : clés d'API avec la liste des points d'accès de chaque portée, thème par compte, versions et extensions de PHP (par version : installation, désinstallation, désactivation), Redis, alertes, PostgreSQL, restauration, DNS-01 manuel et automatique par ACME-DNS, mesures par site, sonde de disponibilité des sites, quotas de disque par site, pare-feu applicatif, antivirus ClamAV, Snapshots cloud, onglets Applications et SSH / FTP), CLI `wpanelctl` (133 commandes, dont 12 du module Git), plusieurs domaines par site et changement du domaine principal (G-343 à G-348, G-361), système de modules permis site par site (page Modules du menu principal, G-332, G-350, G-355 ; module Git : onglet Git d'un site, clés SSH, connexion d'un dépôt, mise à jour et retour arrière, API et `wpanelctl site:git:*`, G-333 à G-339 ; module Console : terminal du compte d'un site dans le navigateur, G-349 à G-354 ; module MCP : fichiers, bases, journaux, vhost, Node.js et Redis d'un site ouverts à un assistant IA par jeton, G-413 à G-426, G-462, G-463), outils de construction des sites (Composer sur le serveur, Node.js et npm sur un site PHP, G-386, G-387), API REST, interface Vite, Tailwind, Flowbite, Alpine avec CSP strict et affichage mobile, démon de métriques, Adminer, Redis propre à chaque site, un compte Linux par site (seul à se connecter en SSH et SFTP, lu par nginx au moyen d'ACL), comptes FTPS propres au site sans compte Linux, pare-feu applicatif ModSecurity et OWASP CRS par site (module et bibliothèque de la distribution, règles CRS 4.30.0 livrées par le paquet), domaine du panneau avec certificat Let's Encrypt, et installation sur machine neuve par `w3panel-install`. Les opérations root (comptes, services, nginx, pare-feu, fuseau, fichiers du système) passent par un programme root, `w3panel-root`, qui refait les contrôles : plus aucun programme générique en root (G-124, G-125, G-128). Essayé sur des VM Debian 13 et Ubuntu 26.04 en amd64 ; arm64 reste à essayer sur une vraie machine.

Systèmes (G-133 à G-135) : **Debian 13 et Ubuntu 26.04 seulement** (amd64 et arm64) ; **nginx de la distribution** (1.26.3 et 1.28.3, HTTP/3 compris) ; **pare-feu applicatif sans compilation** : module ModSecurity et bibliothèque de la distribution, règles OWASP CRS 4.30.0 livrées par le paquet. Un serveur installé avec la 0.4.23 ou une version plus ancienne ne se met pas à jour (le paquet refuse et garde la version installée) : il faut une machine neuve.

Comptes et droits des sites (0.6.8 et 0.6.9, décisions G-239 à G-251) : **un compte Linux par site**. nginx lit les sites par des ACL et n'est plus dans leur groupe ; les nouveaux sites naissent en 640 et 750 (G-239). Aucun compte SSH, SFTP ou FTP ne se crée plus : le compte du site est le seul à se connecter en SSH et SFTP, dès la création du site (G-240, G-241). SSH/SFTP activé ou non par site (`/usr/sbin/nologin` sinon), mot de passe SSH/SFTP permis ou non par site (G-244, G-245). **FTPS** par le compte principal `<compte>.ftp` et jusqu'à 19 autres comptes, chacun enfermé dans un dossier de la racine web, avec des mots de passe tous différents, dans le panneau, `wpanelctl` et l'API `/sites/{site}/ftp-accounts` (G-243 à G-249). Les sites créés avant la 0.6.8 gardent leurs droits (770 et 660) et leurs anciens comptes tant qu'ils ne sont pas convertis, site par site : `wpanelctl site:single-account:convert` et `site:web-access:acl`, ou bouton « Convert to 640 / 750 » de l'explorateur de fichiers (G-242, G-250). Sur un site converti, droits plafonnés à 640 pour les fichiers et 750 pour les dossiers, `.ssh` et `.gnupg` en 700 (G-250) ; seuls `~/.nvm`, `node_modules` et les dossiers `bin` et `.bin` gardent l'exécution pour le propriétaire (740 au plus, G-251).

Version 0.65.1 (2 janv. 2027) : **corrections de sécurité** (audit du 2 janv. 2027) : le panneau ne joint plus le serveur MariaDB ou PostgreSQL de la machine que par son socket Unix, jamais par le port, qu'un compte de site pouvait prendre pendant un redémarrage pour recevoir le mot de passe d'administration (G-508) ; le retour arrière d'une mise à jour remet les bases sous le compte `wpanel`, et root n'écrit plus dans les dossiers de PostgreSQL et de ClamAV ; les fichiers des tâches cron des sites passent en 0640, un site ne lit plus les commandes des autres (G-507). Aucune migration.

Version 0.65.0 (2 janv. 2027) : **versions signées** : les empreintes de chaque version sont signées (Ed25519), le script d'installation refuse une version sans signature valable, et la nouvelle commande `w3panel-update` met un serveur à jour après avoir vérifié cette signature (G-503) ; **accès MCP par le domaine d'un site** : `https://<domaine du site>/mcp`, sur le port 443, désactivé par défaut, réglé dans l'onglet Accès MCP du site (G-504) ; **Git** : une opération n'écrase jamais un fichier non suivi et une écriture interrompue est annulée (G-499) ; **modules externes** : deux tâches ne peuvent plus s'attribuer le même site (G-500) ; **certificats** : un enregistrement www absent ne bloque plus un renouvellement (G-501) ; **reverse proxy** : la règle de cache s'ouvre dans une fenêtre (G-502) ; un site suspendu et protégé par mot de passe affiche la page de suspension (G-505) ; **sécurité de l'accès MCP** (audit du 2 janv. 2027) : le vhost d'un site se lit et se modifie avec tout jeton de ce site, client compris, derrière un contrôle fermé (jetons `{{…}}`, `listen` et `server_name` inchangés, liste fermée de directives, chemins dans le site, aucune nouvelle cible) qui remplace l'ancien, contournable ; l'adresse par le domaine d'un site n'accepte que les jetons du client du site, ceux d'un administrateur ou d'un gestionnaire de sites passant par l'adresse du panneau ; l'éditeur de vhost montre dans une infobulle les balises `{{…}}` et leur valeur pour le site (G-506). Migration 51.

Version 0.64.3 (2 janv. 2027) : **reverse proxy** : les formulaires d'une règle, d'un groupe et d'un backend s'ouvrent dans une fenêtre, sans recharger la page, et un refus s'y lit avec la saisie ; le titre d'une carte est « Groupe <nom> » ; **onglet Journaux d'un site** : la vue « Erreurs » s'appelle « Journaux avancés » (G-498). Aucune migration.

Version 0.64.2 (2 janv. 2027) : **Créer un site** : deux onglets, Sites et Applications (WordPress et les cartes des modules externes, dont Dolibarr), et retour à l'onglet Applications depuis leurs formulaires (G-496) ; **Proxy Management** : toutes les erreurs du formulaire au premier envoi, un même message nomme toutes les adresses ou tous les chemins refusés (G-497). Aucune migration.

Version 0.64.1 (1er janv. 2027) : **reverse proxy, parcours simples** : la carte de création s'appelle « Proxy Management » (G-493) et son formulaire unique couvre une application, plusieurs serveurs (une adresse par ligne) et un cache (G-495) ; les formulaires des onglets restent fermés tant qu'ils ne servent pas, le cache s'active avec sa première règle, et une règle de cache vaut aussi pour une règle de routage au préréglage WebSocket, celle d'un reverse proxy converti (G-494) ; une adresse sans `http://` ni `https://` est refusée avec la forme attendue, dans le panneau, l'API et `wpanelctl`. Aucune migration.

Version 0.64.0 (1er janv. 2027) : **reverse proxy** : tout reverse proxy a trois onglets de plus, sans module à activer : **Routing** (règles par domaine et par chemin, réécriture, en-têtes, préréglages HTTP, WebSocket, SSE et gRPC), **Load Balancing** (groupes de backends, poids, secours, limite de connexions, état observé dans le journal d'accès) et **Cache** (règles par chemin, exclusions, cookies de session, purge) ; rien ne change sur un site tant qu'aucun réglage n'y est enregistré, ensuite W3Panel écrit son vhost ; un vhost modifié à la main n'est remplacé que sur demande (G-480 à G-492) ; API `/sites/{site}/reverse-proxy`, commandes `site:reverse-proxy:show|apply|reset|cache:purge`, deux outils MCP ; la limite des tentatives de connexion d'un site suit une adresse réécrite par un bloc du vhost (G-481) ; plus de section Antivirus dans l'onglet Protection d'un reverse proxy. Migrations 49 et 50.

Version 0.63.0 (1er janv. 2027) : **authentification HTTP basique du panneau** déplacée de Sécurité vers Paramètres > Général, en sous-onglet (G-476, ancienne adresse redirigée) ; **modules** : interrupteur « Activer sur les nouveaux sites » par module intégré, jamais appliqué à un reverse proxy ni à une copie de Staging (G-477) ; **reverse proxy** : onglets SSH / FTP, Explorateur de fichiers, Base de données et Tâches cron masqués tant qu'ils ne servent pas, journaux nginx seuls, plus de Redis ni d'actions personnalisées, ni Git ni Console, FTPS fermé à la création (G-478). Aucune migration.

Version 0.62.1 (1er janv. 2027) : **liste des sites** (G-475) : le badge d'un site en panne montre le message HTTP de sa réponse (« Service Unavailable » pour 503, « Bad Gateway » pour 502…) au lieu de « Down », gardé pour un site qui ne répond pas du tout. Aucune migration.

Version 0.62.0 (31 déc. 2026) : **page Logs** (G-467 à G-472) : les journaux du serveur, des services et du panneau dans un seul tableau (`/admin/logs`, administrateurs) : recherche, filtres, nombre d'événements par niveau, temps réel, export CSV et JSON, secrets reconnus masqués. Onglet Logs d'un site : vue « Errors » (erreurs nginx et PHP du site), l'ancienne vue reste sous « Log files ». **Notifications des événements graves**, actives d'office pour les événements critiques, réglées par « Log events » dans l'onglet Alerts. `wpanelctl logs:query` et `logs:watch` ; en-tête `X-Request-Id` sur le panneau et l'API. Les journaux sont lus à la demande, rien n'est recopié en base ; aucune migration. Nouveaux écrans traduits dans les 33 langues (G-474). Logo du menu agrandi.

Version 0.61.7 (31 déc. 2026) : **utilisateurs SQL gardés** (G-465) : supprimer une base ne supprime plus ses utilisateurs. Ils restent dans la liste du site avec leur mot de passe, bloqués et sans aucun droit, et sont rattachés d'office si la base est recréée sous le même nom ; ils peuvent aussi recevoir une autre base du site. Une base a un ou plusieurs utilisateurs, un utilisateur n'a qu'une base. Même comportement dans l'API, `wpanelctl` et le module MCP. Migration 48.

Version 0.61.6 (31 déc. 2026) : **dumps des bases depuis le panneau** (G-464) : colonne « Dump » de l'onglet des bases d'un site (MariaDB, MySQL, PostgreSQL) pour télécharger un dump compressé et en importer un (`.sql`, `.gz` ou `.zip`, 1 Gio au plus). Un dump dont une seule table existe déjà est refusé en entier ; la base est sauvegardée avant l'import, et un import en échec est défait. **Import d'un dump** (panneau et `wpanelctl db:import`) : avec MariaDB 11.8, l'erreur SQL s'affiche au lieu d'une ligne de tirets.

Version 0.61.5 (30 déc. 2026) : **trois niveaux d'accès pour les jetons MCP** (G-463) : lecture seule (d'office), lecture et écriture (fichiers du site et lignes des bases), accès complet (en plus : bases, tables, utilisateurs SQL et réglages du site). Les jetons déjà créés gardent leur accès, complet compris. Historique des opérations : chemin entier dans une info-bulle, adresse masquée si elle est toujours locale. Contient aussi la 0.61.4.

Version 0.61.4 (30 déc. 2026, jamais proposée à la mise à jour) : **secrets chiffrés en base et tables par le MCP**. **Secrets** (G-458 à G-461) : secret de la double authentification, clés privées des certificats, clé du compte Let's Encrypt et identifiants des hébergeurs chiffrés dans la base du panneau par `/etc/w3panel/app_secret` ; ceux déjà en base sont convertis à la mise à jour (`w3panel db encrypt-secrets`), puis le fichier de la base est réécrit pour ne plus garder les anciennes valeurs. **Module MCP** (G-462) : outil `change_tables` pour créer, modifier et supprimer les tables d'une base du site, jetons en accès complet seulement, base sauvegardée avant chaque appel ; une table occupée est abandonnée après 10 secondes sur MySQL et MariaDB.

Version 0.61.3 (30 déc. 2026) : **sécurité et fiabilité, mise à jour conseillée à tous**. Corrections de la revue de code. **Frontière root** : plages d'adresses de confiance contrôlées avant d'entrer dans la configuration de nginx, Adminer SQLite sans groupe commun à tous les sites et réservé au client du site, commandes des sites transmises sans réinterprétation par systemd, migration des anciens noms limitée aux vrais restes. **Sites** : suppression interrompue qui se relance et qui s'arrête si le vhost est resté sans son compte, changement de version de PHP mené au bout ou défait, réglages simultanés d'un site qui ne s'annulent plus (site occupé : `SITE_BUSY`), remise des permissions qui garde les programmes exécutables. **Panneau** : l'éditeur refuse un fichier qui n'est pas en UTF-8 au lieu de l'abîmer, session expirée signalée, règles UFW menées au bout, sauvegarde lancée à la main même sans planification, liens vers w3panel.io.

Version 0.61.2 (27 déc. 2026) : **version technique**, panneau inchangé : deux essais du module Staging faisaient échouer la CI de nuit (détecteur de concurrence) ; seul le code d'essai est corrigé.

Version 0.61.1 (27 déc. 2026) : **mémoire des limites d'essais** : les tables en mémoire de la connexion, de la double authentification, du mot de passe actuel, de la basic auth et de `/mcp` sont plafonnées à 50 000 clés ; des essais venus de très nombreuses adresses ne les font plus grossir sans borne. Table de connexion pleine : les clés bloquées partent en dernier.

Version 0.61.0 (27 déc. 2026) : **module Staging** (G-451 à G-457) : copie de travail d'un site (fichiers et bases) sous `staging-<domaine>`, protégée par mot de passe, actualisée depuis la production sur demande, sans `.env`, `.git` ni dossiers exclus ; créée par un administrateur ou un gestionnaire, actualisable aussi par le client ; PHP, WordPress, HTML, Node.js et Python. **Sécurité** : les limites d'essais par adresse (connexion, double authentification, mot de passe actuel, basic auth, `/mcp`) comptent une adresse IPv6 pour son /64, comme l'API le faisait déjà. **Certificat du domaine du panneau** : le dossier des défis Let's Encrypt créé par le panneau était illisible par nginx (HTTP 404) ; corrigé, et réparé à la mise à jour.

Version 0.60.0 (26 déc. 2026) : **modules externes officiels** (G-436 à G-448) : onglet « Modules externes » de la page Modules, catalogue signé (ed25519), chaque module dans son propre programme, sous son propre compte, réseau coupé, avec les seules permissions approuvées par l'administrateur ; installation, mise à jour, retour arrière et désinstallation depuis le panneau, pages et routes d'API des modules, page de configuration ; premier module, **Dolibarr** : crée un site Dolibarr depuis le panneau ou par l'API (téléchargé depuis GitHub, jamais dans le paquet). Limites systemd du PHP-FPM d'un site retirées avec le site (G-444).

Version 0.50.3 (23 déc. 2026) : **clé du dépôt Redis** : Redis a changé le 16 déc. 2026 la clé qui signe son dépôt APT (l'ancienne est compromise et révoquée, et son adresse répond 403) ; toute installation neuve s'arrêtait aux dépôts. Catalogue passé à la nouvelle clé (`https://packages.redis.io/keys/deb`, `7D18B3118601AE8E7164060C1DAFBC586C45B649`) ; à la mise à jour, `w3panel-setup` relance `w3panel repos setup` sur un serveur qui a encore l'ancienne (G-435).

Version 0.50.2 (17 déc. 2026) : **affichage de l'installation** : dans un terminal, `w3panel-install` montre des étapes en couleur avec leur durée, les paquets installés qui défilent avec leur version et une barre de progression ; la sortie d'apt va dans `/var/log/w3panel-install.log` (0600), dont la fin est affichée en cas d'échec ; hors terminal, sortie d'avant (G-434). Registre des limites : L390 (extraction proposée pour `.bz2`, `.xz`, `.7z` mais refusée) et L391 (libellés), L388 complétée ; panneau inchangé.

Version 0.50.1 (14 déc. 2026) : **correctif de sécurité** : Go 1.26.12 et `golang.org/x/net` 0.64.0 (`golang.org/x/crypto` 0.60.0 suit) corrigent cinq failles signalées par govulncheck dans `net/http`, `net/http/httputil` et `mime/multipart` (GO-2026-7037, 7039, 7049, 7051, 7052), dont le relais de l'API par `httputil.ReverseProxy` ; code de W3Panel inchangé.

Version 0.50.0 (10 déc. 2026) : **installation sur un serveur dont le dépôt de MariaDB refuse l'adresse IPv6** : le stockage vers lequel ce dépôt redirige répond 403 à certaines adresses IPv6 et 200 à la même machine en IPv4 ; `w3panel repos setup` refait alors la demande en IPv4 et règle APT sur IPv4 (`/etc/apt/apt.conf.d/99w3panel-ipv4`), au lieu d'arrêter l'installation (G-433) ; l'unité `w3panel-api` renvoie à un fichier de documentation livré.

Version 0.40.3 (9 déc. 2026) : **documentation en français et en anglais** (`docs/fr/`, `docs/en/`, même contenu, choix de la langue dans `docs/README.md`) ; registre des limites remis (`docs/fr/developpement/doc_limites-et-constats.md`) et relu contre le code ; page d'accueil du dépôt en anglais (`README.md`, français dans `README.fr.md`) ; passage depuis la 0.39.0 : le dossier vide laissé par l'ancien Redis des sites est retiré avant de poser le lien de compatibilité (G-432).

Version 0.40.2 (8 déc. 2026) : passage des serveurs en 0.39.0 corrigé (essai sur une vraie machine) : format du journal d'accès des vhosts renommé (nginx refusait la configuration), cache de pages de nginx et signatures antivirus renommés, ancien chemin des sockets Redis des sites gardé par un lien ; exemple de jeton DigitalOcean abrégé ; dépôt GitHub W3Panel-Community/w3panel.

Version 0.40.1 (8 déc. 2026) : documentation réorganisée dans `docs/` (architecture, modules, installation, configuration, API, données, sécurité, exploitation, développement). Version 0.40.0 (8 déc. 2026) : **tout sous le nom W3Panel** : paquet, programmes, services, chemins, compte `wpanel`, commande `wpanelctl`, tables ; un serveur en 0.39.0 passe une fois sous ces noms par la commande de mise à jour, avec copie de sécurité et reprise après coupure (G-430). Version 0.39.0 (7 déc. 2026) : **module MCP** : jeton en lecture seule, case cochée d'office (outils de lecture seuls, les autres refusés ; annotation `readOnlyHint`) ; libellés ajoutés depuis la 0.30.0 traduits dans toutes les langues (G-427). Version 0.38.0 (7 déc. 2026) : **module MCP** : bases de données du site (liste, création, utilisateurs, lecture, modification des données seulement par un compte SQL temporaire, suppression ; sauvegarde de la base avant toute modification ou suppression), journaux nginx et PHP-FPM, vhost pour l'administrateur et le gestionnaire de sites (balises `{{…}}` inchangées, rien hors du site, copie avant), informations du site, version de Node.js et Redis du site ; versions PHP et Python en lecture seule (G-425, G-426). **Module Git** : dépôt local du site relié au dépôt du client, Push, Pull et Roll back, clés en écriture ; retour arrière local (G-423) ; onglet Git en deux zones, local à gauche et distant à droite. Onglet Paramètres : le formulaire refusé reste ouvert (G-424). Version 0.37.0 (6 déc. 2026) : **module MCP** : l'assistant ne peut plus supprimer le site, seulement son contenu : la racine, le dossier servi et ses parents ne sont ni supprimés, ni renommés, ni changés de droits, même par un lien ; `change_permissions` ne fait que baisser les droits, sur une seule entrée, sans récursion (G-420) ; suppression d'un site refusée dans le panneau quand le secret applicatif est illisible, comme l'API et `wpanelctl` (G-419). Version 0.36.1 (6 déc. 2026) : page Modules : la carte « Access by site » (une colonne par module) est remplacée par un accordéon « Sites » dans la carte de chaque module, qui liste tous les sites à cocher et n'enregistre que ce module (G-418). Version 0.36.0 (6 déc. 2026) : **module MCP** : un assistant IA compatible MCP (Claude Code, Cursor, VS Code) lit et modifie les fichiers d'un seul site (`htdocs`, sous le compte du site) avec un jeton propre à ce site, à durée limitée, révocable, journalisé ; aucune commande ni base ; onglet MCP Access, point d'entrée `/mcp` (G-413 à G-417) ; faille du gestionnaire de fichiers corrigée (écriture par un lien symbolique vers l'extérieur, G-416). **Alertes fiables** : file d'envoi avec reprises pendant 24 h, problèmes suivis par état avec rappel et retour, état des envois dans l'onglet Alerts (G-411, ARC-30). **Suspension des sites** : un administrateur suspend et réactive un site (liste des sites, API, `wpanelctl site:suspend` et `site:reactivate`), page 503 aux visiteurs (G-412). Version 0.35.0 (5 déc. 2026) : fenêtre d'une action personnalisée mise à jour d'elle-même à la fin du lancement, sans bouton Refresh (G-409) ; panneau derrière le proxy de Cloudflare : adresse du visiteur lue dans `CF-Connecting-IP` pour le limiteur de connexion, Login Protection, les journaux et « My IP » (G-410, lot C3). Version 0.34.0 (5 déc. 2026) : **bases SQLite3 liées** : un fichier SQLite existant du site se lie à l'onglet Databases (explorateur limité au site, en-tête contrôlé, fichier jamais touché) et s'ouvre dans un Adminer SQLite propre au site, sous son compte (G-407, G-408). Version 0.33.1 (5 déc. 2026) : dossier de travail des actions personnalisées choisi dans une liste (`htdocs` et ses sous-dossiers, G-406). Version 0.33.0 (5 déc. 2026) : **Sécurité > Login Protection** : protections natives des connexions du panneau, de SSH/SFTP et du FTP/FTPS à la place de Fail2ban (G-397 à G-401) ; module Git : commandes après la mise à jour (G-403) et fenêtre du commit actuel (G-395) ; **actions personnalisées des sites** : boutons de commandes shell dans le menu et les tuiles d'un site (G-404) ; Paramètres avec la navigation des sites (G-405) ; nom W3Panel partout (G-402), purges SQLite par lots (G-394), indicateur dans les boutons d'envoi (G-393).

Version 0.32.0 (4 déc. 2026) : **W3Panel** : nouveau nom affiché, logos et icônes ; thème Nordique au rouge du logo (G-389) ; paquets publiés sous un nouveau nom de fichier, le script d'installation prenant aussi l'ancien (G-390, G-391) ; onglet Git : dossiers proposés depuis `htdocs/<domaine>`, seulement s'ils existent (G-388).

Version 0.31.0 (4 déc. 2026) : **outils des sites** : Composer installé sur le serveur, à l'installation et par la mise à jour (G-386) ; carte **Node.js** dans les réglages d'un site PHP, qui installe Node.js et npm par nvm pour les outils de construction comme Vite (G-387).

Version 0.30.1 (4 déc. 2026) : **reprise d'un serveur** : la sauvegarde système joint la liste des paquets PHP installés, et `w3panel-rebuild` réinstalle les versions et extensions de PHP qui manquent avant de recréer les sites (G-385, L379) ; deux essais de la CI de nuit corrigés (course dans la console, délai du démarrage HTTPS).

Version 0.30.0 (4 déc. 2026) : **fiabilité**, corrections de l'audit du 3 déc. 2026 au soir (P0, P1, P2-2, P2-5, P2-13 ; G-366 à G-384). **Reprise d'un serveur** reprenable site par site, repli sur les archives précédentes, PostgreSQL réinstallé, essayée pour de vrai d'une VM Debian 13 vers une VM Ubuntu 26.04 (G-372, G-384) ; **sauvegardes** qui ne passent plus pour bonnes après un échec, **restauration défaite** en cas d'échec (G-373, G-374) ; opérations annulées et défaites à l'arrêt du panneau (G-371) ; mise à jour en erreur si le panneau ne répond pas, panneau et API arrêtés pendant les migrations (G-379) ; tâches de nuit à priorité réduite (G-382) ; certificats renouvelés à 30 jours (G-381) ; métadonnées de l'hébergeur bloquées pour PHP et la console (G-375) ; sessions fermées par `user:reset:password` (G-380) ; publication seulement après une CI verte, essais en CI sur Debian 13 et Ubuntu 26.04, contre un vrai MariaDB et PostgreSQL, migrations depuis les bases des versions 0.5.0, 0.10.0 et 0.11.0 (G-378, G-383) ; traductions terminées dans les 33 langues (G-367).

Documentation : `docs/`, en français dans `docs/fr/` (sommaire `docs/fr/README.md`) et en anglais dans `docs/en/` (sommaire `docs/en/README.md`, même contenu) :
- `docs/fr/architecture/` : vue d'ensemble, composants, flux et cycle de vie ;
- `docs/fr/modules/` : noyau du panneau, front, système et opérations root, sites, certificats, bases SQL, sauvegardes, supervision, sécurité des sites, modules optionnels (Git, Console, MCP, Staging), utilitaires ;
- `docs/fr/installation/`, `docs/fr/configuration/` : installer, mettre à jour, désinstaller ; paramètres ;
- `docs/fr/api/` : API REST et ligne de commande (`wpanelctl`) ;
- `docs/fr/donnees/`, `docs/fr/securite/`, `docs/fr/exploitation/`, `docs/fr/developpement/` : modèle de données, sécurité, exploitation et dépannage, développement.

Seuls les fichiers `doc_*` de `docs/fr/` et leur traduction de `docs/en/` sont dans le dépôt : le reste à faire (`todo_*`), les lots de correction (`lot_*`), les audits et les comparaisons restent hors du dépôt.

## Compiler et tester

Le front (gabarits, CSS, JS de `web/`) est compilé par Vite, **avant** Go, qui l'intègre au binaire (`docs/fr/modules/doc_front.md`, G-038) :

```sh
make front    # npm ci --ignore-scripts (si le verrou a changé) + vite build → internal/frontend/dist
make build    # front puis w3panel, w3paneld, w3panel-api dans build/bin/
make test     # front, tests du plugin Vite, go vet, gofmt, go test
make deb      # packaging/build-deb.sh
make clean    # build/, front compilé, web/node_modules
```

Sans `make`, depuis `W3Panel/` :

```sh
(cd web && npm ci --ignore-scripts && npm run build)
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(git describe --always)" -o w3panel ./cmd/w3panel
```

Go 1.26 (la directive `toolchain` de `go.mod` télécharge la bonne version si besoin). Node.js ^20.19 ou ≥ 22.12 est nécessaire pour compiler, jamais sur le serveur. Un `w3panel serve` compilé sans le front refuse de démarrer (« front non compilé ») ; `w3panel-api` et `w3paneld` n'utilisent pas les gabarits. Aucun test n'exige root, nginx ni PHP-FPM, et aucun ne modifie le système.

## Conventions du code

- Chaque fonction, méthode et type porte un commentaire en français, au-dessus de sa déclaration ; les noms sont explicites (pas d'abréviation obscure).
- Aucun nom de produit tiers dans le code ni la documentation (`TestNoVendorNames`).

## Commandes

```
w3panel [--config FICHIER] serve
w3panel config check | tls check | db check | db migrate [--create]
w3panel db backup [--dir D] [--keep N]   # copie cohérente de la base
w3panel db snapshot --dir D               # copie des bases du panneau et de l'API (mise à jour avec retour arrière)
w3panel db register-server [--engine mysql|postgresql] [--host H] [--port P] --user U [--check] < mot de passe
w3panel db purge-events [--keep-days N]   # événements de plus de N jours (cron : 365)
w3panel metrics site-disk                 # place occupée par chaque site (du sous son identité ; cron)
w3panel repos check [--all] [--with-postgresql] | setup [--dry-run] [--with-postgresql] | packages | platform   # dépôts APT signés (G-039), système pris en charge (G-133)
w3panel-api serve | keys create|renew|list|set-ips|revoke | jobs active | openapi   # API REST (docs/fr/api/doc_api-rest.md)
w3panel tls selfsigned --cert F --key F [--host H]... [--days N] [--force]
w3panel version | w3panel-api version | w3paneld --version
w3panel ctl <commande wpanelctl>     # ou : lien symbolique « wpanelctl » → w3panel
w3paneld [--config FICHIER] [--once]   # démon de métriques (tables instance_* et w3panel_site_*), sans réseau
w3panel-acmedns [--state F] [--socket S] [--dns-port P]   # serveur ACME-DNS (G-191), lancé par son unité
```

Sur un serveur installé avant la 0.40.0, l'ancien nom de `wpanelctl` reste un lien vers lui jusqu'à la fin de la compatibilité : scripts et tâches planifiées des administrateurs continuent de marcher.

## Paquet Debian

```sh
packaging/build-deb.sh [--arch amd64|arm64]   # build/deb/w3panel_<version>_<arch>.deb et w3panel-install (compile aussi le front)
```

Machine neuve : `curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash` (G-053 ; options `--php`, `--with-postgresql`, `--domain`, `--version`) ; mise à jour : la même commande avec `-s -- --update` (G-058) ; un serveur installé avant la 0.40.0 passe une fois sous les noms W3Panel par cette même commande (`docs/fr/installation/doc_installation.md`) ; ou en root `./w3panel-install --package ./w3panel_<version>_<arch>.deb` installe dépôts signés, services des sites et paquet. Détails, mise à jour et désinstallation : `docs/fr/installation/doc_installation.md`.

## Configuration

Fichier TOML (`/etc/w3panel/config.toml` par défaut, ou `--config`, ou `W3PANEL_CONFIG`). Toutes les clés sont facultatives :

```toml
[server]
listen = ":8443"
# plain_http = ""            # "" = HTTPS natif (production) ; "dev" (boucle locale) ; "proxy"
# trusted_proxies = []       # mode "proxy" uniquement
request_timeout_secs = 90
shutdown_timeout_secs = 20
# read_header_timeout_secs = 10
# idle_timeout_secs = 120
# max_header_bytes = 65536

[server.tls]
cert_file = "/opt/w3panel/services/nginx/ssl-certificates/cert.crt"
key_file = "/opt/w3panel/services/nginx/ssl-certificates/private.key"
reload_interval_secs = 60
custom_domain_cert_file = "/opt/w3panel/services/nginx/ssl-certificates/custom-domain.crt" # domaine personnalisé (SNI)
custom_domain_key_file = "/opt/w3panel/services/nginx/ssl-certificates/custom-domain.key"

[database]
path = "/opt/w3panel/htdocs/app/data/db.sq3"
busy_timeout_ms = 5000

[log]
level = "info"    # debug, info, warn, error
format = "text"   # text, json

[app]
secret_file = "/etc/w3panel/app_secret"   # secret de l'application, mode 0640
autologin_token_dir = "/opt/w3panel/htdocs/app/files/var"   # fichiers .token_<jeton>
setup_token_file = "/opt/w3panel/htdocs/app/data/setup_token" # jeton du premier administrateur (w3panel-setup)
adminer_socket = "/run/w3panel-adminer/php-fpm.sock"        # vide : Adminer désactivé
adminer_script = "/usr/share/w3panel/adminer/index.php"
resources_dir = "/usr/share/w3panel/resources"           # squelettes, logrotate, redirections, cache de pages
vhost_templates_dir = ""                                 # vide : <resources_dir>/vhost-templates (vhost-templates:import)
http3 = false                                            # redirections HTTP/3 des nouveaux sites
acme_directory_url = "https://acme-v02.api.letsencrypt.org/directory"                  # certificats des sites
acme_staging_directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory" # essai à blanc ; vide : aucun
file_manager_max_mb = 512                                # taille maximale d'un fichier du gestionnaire
basic_auth_file = "/opt/w3panel/services/nginx/basic-auth/credentials" # basic auth du panneau (absent : désactivé)
version_check_url = "https://w3panel.siladel.fr/release/LATEST"   # dernière version publiée (vide : aucun contrôle)

[system]
sudo_path = "/usr/bin/sudo"
dry_run = false    # true : aucune commande système exécutée

[api]              # w3panel-api (docs/fr/api/doc_api-rest.md)
listen = ":8444"
database_path = "/opt/w3panel/htdocs/app/data/w3panel-api.sq3"
rate_limit_per_minute = 120
audit_retention_days = 90
# allowed_ips = []
```

Variables d'environnement prioritaires : `W3PANEL_LISTEN`, `W3PANEL_PLAIN_HTTP`, `W3PANEL_TRUSTED_PROXIES`, `W3PANEL_TLS_CERT_FILE`, `W3PANEL_TLS_KEY_FILE`, `W3PANEL_DATABASE_PATH`, `W3PANEL_DATABASE_BUSY_TIMEOUT_MS`, `W3PANEL_LOG_LEVEL`, `W3PANEL_LOG_FORMAT`, `W3PANEL_APP_SECRET_FILE`, `W3PANEL_SETUP_TOKEN_FILE`, `W3PANEL_RESOURCES_DIR`, `W3PANEL_VHOST_TEMPLATES_DIR`, `W3PANEL_SYSTEM_DRY_RUN`.

## Arborescence

```
cmd/w3panel/            panneau (serve), commandes d'exploitation, CLI wpanelctl (selon le nom du binaire)
cmd/w3panel-api/        API REST (serve, keys, openapi)
cmd/w3paneld/           démon de métriques, sans réseau
cmd/w3panel-chown-tree/ changement de propriétaire sans suivre les liens (lancé en root par sudo)
cmd/w3panel-root/       opérations root contrôlées du côté root : comptes, services, nginx -t, pare-feu, fuseau, fichiers du système (par sudo)
cmd/w3panel-logread/    lecture des journaux pour la page Logs (root, ou compte du site)
cmd/w3panel-restore-files/ extraction et mise en place des fichiers restaurés (sous le compte du site)
cmd/w3panel-acmedns/    serveur ACME-DNS : DNS de la zone déléguée, API sur socket Unix (G-191)
cmd/w3panel-modtool/    publication des modules externes officiels (clé, contrôle, paquet, catalogue signé) : poste de l'éditeur, jamais dans le paquet

internal/app/           assemblage des composants pour chaque commande
internal/services/      cas d'usage assemblés pour le panneau, la CLI et l'API (G-211)
internal/config/        configuration typée et validée
internal/httpserver/    serveur HTTP(S), arrêt gracieux : opérations en cours annulées après le délai, retours arrière attendus (G-371)
internal/lifecycle/     suivi des requêtes et des tâches de fond du panneau, annulées puis attendues à l'arrêt (OPS-01, G-371)
internal/tlsconf/       certificat : validation, rechargement, auto-signé, domaine du panneau (SNI)
internal/web/           routeur, intercepteurs, /healthz, ressources statiques
internal/frontend/      front compilé par Vite (dist/, non versionné), intégré au binaire
internal/view/          moteur de gabarits (gonja), fonctions des gabarits, contrôle au démarrage
internal/i18n/          traductions XLIFF (33 langues)
internal/routes/        table des routes, génération d'URL (path)
internal/form/          formulaires (noms, rendu, CSRF)
internal/validate/      contraintes de validation et leurs messages
internal/panel/         pages du panneau et contrôle d'accès
internal/cli/           wpanelctl : options, profils selon SUDO_USER, commandes
internal/api/           API REST : routes, clés (apikey), tâches (jobs), OpenAPI

internal/store/         SQLite : ouverture, schéma, migrations, contrôle
internal/secret/        chiffrement des secrets (clé de l'application)
internal/addrkey/       adresse d'un client dans la clé d'un limiteur (IPv6 par /64)
internal/auth/          mots de passe, TOTP, limitation des tentatives
internal/session/       sessions serveur, cookie, CSRF
internal/account/       comptes, connexion, MFA, journal d'audit, premier administrateur
internal/qrcode/        QR code SVG (double authentification)

internal/system/        commandes système sans shell, listes fermées, écriture atomique, faux exécuteur
internal/rootop/        contrôles de w3panel-root (comptes gérés, unités, règles de pare-feu, fuseaux, fichiers et contenu des vhosts)
internal/chowntree/     changement de propriétaire par descripteurs (openat2)
internal/site/          sites : lecture, accès par site, versions PHP/Python/Node.js
internal/sitecreate/    création de sites (étapes avec annulation, certificat initial, WordPress)
internal/hostrebuild/   reconstruction des sites après la perte du serveur (w3panel-rebuild, G-323), reprise par journal et repli sur l'archive précédente (G-372)
internal/siteops/       opérations des sites (vhost, pools, réglages, suppression, sockets des applications, proxys inverses)
internal/sitelock/      verrou d'un site commun au panneau, à l'API et à wpanelctl (G-204)
internal/sitedomain/    noms servis par les sites : domaines associés, jokers, conflits (G-343)
internal/sitenames/     migration des fichiers d'un site du nom de son domaine vers celui de son compte (G-359)
internal/vhost/         rendu des vhosts nginx
internal/vhostguard/    contrôle fermé du vhost modifié par un jeton MCP (jetons, listen, server_name, liste de directives)
internal/vhosttpl/      modèles de vhost
internal/phpfpm/        pools PHP-FPM (socket Unix)
internal/psl/           Public Suffix List intégrée
internal/certs/         certificats des sites (import, Let's Encrypt HTTP-01, DNS-01 manuel et automatique, renouvellement)
internal/acmedns/       serveur ACME-DNS intégré, comptes des sites et du domaine du panneau (G-191, G-193)
internal/customdomain/  domaine du panneau : certificat auto-signé, importé ou Let's Encrypt (HTTP-01 ou DNS-01 automatique), vhost nginx des défis et redirections
internal/sitesecurity/  sécurité des sites (basic auth, Cloudflare, IP et robots bloqués)
internal/clamrelay/     relais de ClamAV : commandes d'analyse seules, places par compte (G-264, LP-AUDIT-192)
internal/antivirus/     antivirus ClamAV : analyses, quarantaine, cœur de WordPress, signatures web (G-220 à G-224)
internal/waf/           pare-feu applicatif des sites (ModSecurity et OWASP CRS : réglages, exclusions, événements)
internal/htpasswd/      hachage SHA-512 crypt des fichiers de basic auth
internal/siteusers/     connexion du compte du site (SSH, SFTP), comptes FTPS, accès par site, comptes d'avant G-240 et leur conversion
internal/webaccess/     accès de nginx aux sites par ACL, plafond des droits 640 et 750, zones d'exécution (G-239, G-250, G-251)
internal/cronjobs/      tâches cron des sites
internal/siteshell/     commandes shell sous le compte d'un site, confinées par systemd-run (commandes Git après la mise à jour G-403, w3panel-root shell run)
internal/siteaction/    actions personnalisées des sites : boutons de commandes shell du menu et des tuiles d'un site (G-404)
internal/sitestaging/  Staging d'un site : création, copie de la production, actualisation, retour arrière (G-451), prêtés au module Staging
internal/stagingfiles/  fichiers d'un Staging : lecture sous le compte de la production, extraction et échange sous celui du Staging (w3panel-restore-files)
internal/stagingname/  noms d'un Staging et préfixe réservé (staging. et staging-)
internal/sitesqlite/    bases SQLite3 liées à un site : stockage, contrôle sous le compte du site, Adminer SQLite du site (G-407, G-408, docs/fr/modules/doc_bases-sql.md)
internal/pagecache/     cache de pages de nginx des sites (réglages, zones, contrôleurs, purges)
internal/module/        système de modules : contrat, registre, activation, migrations des modules (G-332)
internal/modules/git/   module Git : onglet Git des sites, tables, historique des opérations (docs/fr/modules/doc_modules-optionnels.md)
internal/modules/mcp/    module MCP : /mcp, jetons à trois accès, outils de fichiers, bases, journaux, vhost, proxy inverse et réglages d'un site
internal/sitemcp/       accès MCP par le domaine d'un site : réglage, socket confié à nginx (G-504)
internal/modules/git/gitexec/  partie root du module Git : dossier vérifié sans lien, git durci sous le compte du site (systemd-run)
internal/modules/staging/   module Staging : onglet, droits, lien entre les deux sites, suivi des copies (G-451)
internal/proxyconf/     configuration d'un proxy inverse : document et contrôle, rendu du vhost, état des backends et du cache lu dans le journal d'accès (G-488)
internal/siteproxy/     proxys inverses : les trois états, enregistrement du document et mise en service du vhost, retour arrière, zone de cache et purge (G-488)
internal/modules/console/   module Console : terminal Bash d'un site (onglet, WebSocket, sessions, terminal du panneau ; partie root : bash confiné par systemd-run --pty, sous le compte du site) (docs/fr/modules/doc_modules-optionnels.md)
internal/siteredis/     Redis propre à chaque site (w3panel-redis@<compte>), limites mémoire
internal/sitelogs/      journaux des sites
internal/logread/       lecture des journaux de la machine (w3panel-logread) : journald et fichiers, pages, compteurs, suivi
internal/logview/       page Logs : qui lit quoi, fusion du système et des sites, positions, temps réel
internal/logwatch/      notification des événements graves des journaux (wpanelctl logs:watch)
internal/logevents/     journaux structurés : modèle, masquage des secrets, sources et analyseurs (docs/fr/modules/doc_journaux.md)
internal/filemanager/   gestionnaire de fichiers (sous l'utilisateur du site), lecture des permissions
internal/sqldump/       lecture d'un dump SQL sans l'exécuter : objets créés ou touchés (import depuis la page des bases)
internal/sqlserver/     serveur de bases des sites, quel que soit son moteur
internal/mysqladmin/    administration MariaDB (bases, comptes, droits)
internal/pgadmin/       administration PostgreSQL (bases, rôles propriétaires, utilisateurs)
internal/pginstall/     installation de PostgreSQL ou de ses outils seuls depuis l'administration
internal/databases/     bases et utilisateurs SQL des sites, serveurs SQL, comptes d'import temporaires
internal/adminer/       Adminer : connexion automatique, relais
internal/fastcgi/       client FastCGI (Adminer)
internal/backup/        sauvegardes locales des bases, dumps et imports
internal/remotebackup/  sauvegarde distante (rclone), catalogue, restauration, chiffrement age
internal/backupexcludes/ exclusions de la sauvegarde distante, retirées avec le site (G-197)
internal/restorefiles/  extraction sûre d'une archive de site, remplacement des fichiers
internal/cloud/         instantanés Hetzner, Vultr, DigitalOcean, AWS, GCE, et ZFS du dataset de /home
internal/dashboard/     séries du tableau de bord
internal/metrics/       mesures écrites par w3paneld (serveur, processeur et mémoire des sites)
internal/sitemetrics/   mesures par site : graphiques, classement, disque (du), nettoyage
internal/instance/      informations du serveur
internal/phpversions/   versions de PHP-FPM (installation, retrait, versions proposées), extensions interdites
internal/firewall/      pare-feu UFW de l'administration
internal/loginprotection/ Sécurité > Login Protection : réglages du limiteur du panneau, de sshd et de ProFTPD, exceptions communes, adresses bloquées (G-397 à G-401, docs/fr/modules/doc_securite-sites.md)
internal/hostadmin/     services, journaux systemd, fuseau, ProFTPD, redémarrage, basic auth du panneau
internal/notify/        notifications de l'administration
internal/monitor/       seuils du serveur et état des services (monitor:check, G-267, G-318)
internal/leftovers/     inventaire en lecture seule des comptes, vhosts et fichiers cron sans site (tasks:check, G-371)
internal/legacyname/    anciens noms d'avant 0.40.0, seul endroit du code où ils figurent : migration des serveurs installés avant (TestNoLegacyNames)
internal/taskstate/     dernière réussite des tâches planifiées, alertes de fraîcheur (G-267)
internal/uptime/        sonde de disponibilité des sites (G-306)
internal/diskquota/     quotas de disque des sites : état, contrôles, alertes (G-299 à G-303)
internal/appproxy/      relais des applications Node.js et Python, mode port contrôlé (G-214, G-266)
internal/alerts/        alertes externes : e-mail (SMTP), webhook signé, garde anti-SSRF
internal/versioncheck/  contrôle de version
internal/appversions/   onglet Paramètres > Applications : applications installées, versions, mises à jour disponibles
internal/appupgrade/    règles communes au panneau et à w3panel-root pour la mise à jour d'une application
internal/uiskin/        thème de l'interface choisi par chaque compte (8 thèmes)
internal/repos/         dépôts APT tiers : catalogue, vérification des signatures, sources deb822
internal/extmodule/     modules externes officiels : manifeste, paquet, catalogue signé ed25519, versions (docs/fr/modules/doc_modules-externes.md)
internal/extmanage/     modules externes côté panneau et wpanelctl : catalogue, installation, mise à jour, retrait, état en base
internal/extmodule/host/ socket des capacités : permissions, tâches et retour arrière des modules externes
internal/extpage/       pages décrites en JSON par les modules externes : lecture, définition signée des formulaires, conversion des valeurs
internal/modtool/       outils de w3panel-modtool : clé chiffrée par phrase secrète, empaquetage reproductible, publication et vérification du catalogue
internal/phpjson/       json_encode de PHP (ordre des clés, échappements)
internal/doccheck/      cohérence documentation ↔ tests, absence de noms de produits tiers (tests)

web/                    sources du front : gabarits (templates/), Vite, Tailwind, Flowbite, Alpine (src/), images (public/)
resources/              installé dans /usr/share/w3panel/resources (squelettes, logrotate, nginx, page-cache, nvm, modèles de vhost, modèles
                        de sshd (connexion des comptes des sites), FTPS de ProFTPD et des pools PHP-FPM ; le modèle des pools est aussi intégré aux binaires, G-189)
packaging/              paquet Debian : build-deb.sh, VERSION, config.toml, w3panel-install, w3panel-setup, deploy-ssh.sh, debian/, systemd/ (dont
                        w3panel-redis@.service, w3panel-acmedns.service, w3panel-app@.socket et .service, w3panel-clamd.service), sudoers/, cron/, logrotate/, bin/ (wpanelctl, wpanelctlWrapper), libexec/ (scripts lancés en root),
                        system/ (nginx, ProFTPD), apt/ (crochets d'apt), waf/ (règles CRS et leur contrôle), adminer/, bashrc/, release-site/ (script d'amorçage et publication sur w3panel.siladel.fr)
docs/                   documentation (liste en tête de ce fichier)
doc_technique/          documentation technique (architecture, modules, données, API, exploitation ; README.md en tête)
```

## Licence

`GPL-3.0-only` : licence publique générale GNU, version 3 seulement, texte complet dans `LICENSE`. Le paquet la déclare dans `/usr/share/doc/w3panel/copyright` (`packaging/debian/copyright`). Les composants tiers gardent leur propre licence (Adminer, règles OWASP CRS, Swagger UI, xterm.js, Chart.js, bibliothèques Go et JavaScript).
