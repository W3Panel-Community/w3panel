# Module Git

État au 4 déc. 2026 : version 0.31.0. Module publié en 0.11.0, essayé sur les deux VM (Debian 13, Ubuntu 26.04). Décisions : `doc_decisions.md`, G-332 à G-339 et G-350.

Le module relie un dossier d'un site à un dépôt Git distant : GitHub, GitLab, Bitbucket ou serveur personnel, public ou privé. Il clone ou reprend le dépôt, suit une branche, met le site à jour et revient à une version antérieure. Il ne pousse jamais rien vers le dépôt distant.

## 1. Activer le module

- **Programmes** : `git` et `ssh` (paquets `git` et `openssh-client`). Le paquet W3Panel les recommande : une installation neuve les installe, une mise à jour non (`apt install git openssh-client`). Modules indique ceux qui manquent.
- **Activation** : Modules > Git > Enable, ou `wpanelctl module:enable --name=git`. Les tables du module sont créées à ce moment.
- **Désactivation** : l'onglet Git disparaît, l'API répond 404 `MODULE_DISABLED`, les commandes `site:git:*` sont refusées. Rien n'est effacé : dépôts, clés et historique reviennent tels quels à la réactivation.
- **Accès par site** (G-350) : activé, le module n'est utilisable que sur les sites cochés dans l'accordéon « Sites » de sa carte, page Modules (G-418 ; ou `wpanelctl module:site:enable --name=git --domainName=…`), pour tout le monde, administrateur compris. Sans case, l'onglet Git est absent, l'API répond 404 `MODULE_DISABLED` et les commandes `site:git:*` sont refusées pour ce site ; ses données restent. Aucun site n'est coché par défaut : à la mise à jour, Git disparaît des sites existants jusqu'à ce que l'administrateur coche leur case (choix de l'utilisateur du 2 déc. 2026). La carte signale par « Données » les sites qui ont déjà un dépôt relié ou des clés.
- **Réglages** (Modules > Git, administrateurs) : hôtes permis sur un réseau privé (§5.4).

## 2. Utilisation dans le panneau (onglet Git d'un site)

### 2.1 Clés SSH du site

Une clé ne sert qu'à un dépôt privé. Un dépôt public se clone en HTTPS, sans clé.

- **Generate** : nom (proposé : `deploy_<domaine>`), passphrase facultative (8 caractères au moins, demandée de nouveau à chaque opération, jamais gardée). Ed25519, 5 clés au plus par site.
- **Clé publique** : affichée abrégée (type, début et fin, nom), entière seulement par le bouton qui la copie. La clé privée ne quitte jamais le serveur : ni la page, ni l'API, ni `wpanelctl` ne la montrent.
- **Où donner la clé publique** : en **clé de déploiement en lecture seule** du dépôt :
  - GitHub : Settings > Deploy keys du dépôt ;
  - GitLab : Settings > Repository > Deploy keys ;
  - Bitbucket : Repository settings > Access keys.

  Une clé de compte (`https://github.com/settings/keys`) marche aussi, mais elle ouvre en écriture **tous** les dépôts du compte. Elle est déconseillée (§4.2).
- **Delete** : refusé tant que le dépôt relié utilise la clé.

### 2.2 Relier un dépôt (Connect a repository)

1. **Fournisseur** : serveur personnel, GitHub, GitLab ou Bitbucket, public ou privé.
2. **URL** :
   - un dépôt public se donne en HTTPS (`https://github.com/owner/repository.git`) ;
   - un dépôt privé se donne en SSH (`git@github.com:owner/repository.git` ou `ssh://git@host:port/path.git`).
3. **Dossier** (liste déroulante), en partant de `htdocs` : dossier du site, `htdocs/<premier élément de la racine web>` (par défaut) ; racine web si elle est plus bas (`<domaine>/public` des modèles Laravel, Symfony et CodeIgniter 4, `web` de Drupal, `www` de Jelix) ; `public`, `public_html` et `app` du dossier du site ; ou « Other directory », qui affiche un champ de saisie. Seuls les dossiers qui existent sont proposés (G-388). Le chemin complet est affiché. Sont exclus : dossiers cachés, `logs`, `tmp` et `backups`.
4. **Dépôt déjà présent ou non** sur le serveur.
5. Pour un dépôt privé, rien à remplir : la clé la plus récente du site est prise d'office (la liste des clés n'apparaît que si le site en a plusieurs). Donner la clé publique au responsable du dépôt reste à faire avant, hors du panneau.

Si la clé a une passphrase, une fenêtre la demande au moment de chaque opération qui joint le dépôt (lecture des branches, clone, Update site, Test access, Change branch). Elle n'est jamais gardée.

Le panneau essaie l'accès au dépôt. Pour un serveur personnel, il affiche les empreintes de ses clés d'hôte, à comparer avec celles que donne l'administrateur du serveur. Il lit ensuite l'état du dossier et propose l'opération qui convient :

| État du dossier | Opération |
|---|---|
| absent ou vide | **clone** de la branche choisie |
| dépôt Git présent | **reprise** : `origin` ajouté, ou remplacé sur confirmation s'il pointe ailleurs |
| fichiers sans dépôt | **création d'un dépôt** sur confirmation : `git init` puis passage sur la branche. Aucun fichier n'est déplacé ni supprimé ; si un fichier du dépôt devait en écraser un, l'opération est refusée et donne la liste des fichiers en cause. |

La branche par défaut du dépôt est présélectionnée. Elle est lue sur le serveur distant, jamais supposée être `main` (essayé avec `master` et `production`).

Le module ne change pas le vhost. Si le dépôt est dans un sous-dossier qui doit être servi, la racine web se règle dans l'onglet Settings du site.

### 2.3 Site relié

- **Commit actuel** : empreinte courte et titre, coupé sur une ligne. L'icône (i) ouvre une fenêtre avec l'empreinte complète, l'auteur, la date, le message entier (16 Kio au plus) et les fichiers changés par ce commit, avec les lignes ajoutées et retirées. Un commit de fusion est comparé à son premier parent. La liste s'arrête à 100 fichiers, mais les totaux restent exacts. Tout est lu par la même commande git que l'état du dépôt, sous le compte du site, sans textconv ni diff externe. L'API rend les mêmes champs dans `working` (`author`, `body`, `files`, `filesCount`, `filesMore`, `insertions`, `deletions`).
- **Update site** : `fetch` de la branche suivie, puis avance rapide seulement (`merge --ff-only`). La réponse donne les versions avant et après, les commits appliqués et les fichiers touchés. L'opération est refusée si :
  - un fichier suivi par Git a été modifié sur le serveur (la liste est donnée) ;
  - le dépôt du serveur a des commits absents du dépôt distant ;
  - un fichier non suivi serait écrasé.
- **Roll back** : retour à la version d'avant la dernière mise à jour. **Restore this version** fait de même avec une version de l'historique.
  - Un aperçu montre les commits retirés et les fichiers touchés.
  - Il n'y a ni réseau ni clé : seule la version présente sur le serveur compte, et elle doit appartenir à la branche suivie.
  - Seuls les fichiers suivis par Git reviennent en arrière. La base de données, les fichiers envoyés et les dossiers ignorés (`vendor`, `node_modules`) ne changent pas. Les fichiers non suivis sont gardés.
  - Le badge « Rolled back » reste affiché jusqu'à la mise à jour suivante, qui réapplique les commits retirés.
- **Change branch** : branches lues sur le dépôt distant. La nouvelle branche doit être en retard ou à jour par rapport au dépôt distant (avance rapide).
- **Commandes après la mise à jour** (G-403) : champ sous le bouton **Update site**. Les commandes shell qu'il contient sont lancées après une mise à jour qui applique des commits, dans le dossier du dépôt, sous le compte du site.
  - **Droits** : seuls l'administrateur et le gestionnaire de sites les écrivent, dans le panneau comme dans l'API (route réservée aux gestionnaires). Un client les voit en lecture seule ; un envoi de sa part est refusé (403).
  - **Quand** : seulement si la mise à jour a appliqué des commits. Rien n'est lancé si le site était déjà à jour, ni après un retour arrière ou un changement de branche.
  - **Comment** : `sh -e -c` (la première commande en échec arrête les suivantes), 4096 caractères et 50 lignes au plus, arrêt au bout de 10 minutes. `php` prend la version PHP du site, mais `composer` celle du serveur, comme dans la console (L381) : écrire `php /usr/bin/composer install …`. Sortie d'erreur mêlée à la sortie standard.
  - **Dans le panneau**, elles tournent en arrière-plan : la page rend la main dès que Git a fini. Toute autre opération Git du site est refusée tant qu'elles tournent, et un bandeau le signale. **Par l'API**, la tâche de mise à jour les attend et rend leur résultat (`commands`). **Par `wpanelctl site:git:pull`**, la commande les attend et rend 1 si elles échouent.
  - **Résultat** : une ligne `commands` dans l'historique, avec la version posée par la mise à jour, le résultat, la durée et la fin de la sortie (8 Kio, sans couleurs, barres de progression réduites à leur dernier état), dépliable. Un échec n'annule pas la mise à jour : le code reste à la nouvelle version.
  - **Journal d'audit** : `GIT_COMMANDS` (commandes changées, texte compris) et `GIT_COMMANDS_RUN` (résultat de chaque exécution).
- **Test access** : nouvel essai, au besoin avec une autre clé du site.
- **Disconnect** : le panneau oublie le dépôt. Le dossier, `.git`, les fichiers, la clé et l'historique restent.
- **Historique** : 200 dernières opérations par site, avec l'auteur, la branche, le résultat, les versions avant et après et un message nettoyé. Aucun secret n'y entre.

Ni la mise à jour ni le retour arrière ne purgent le cache de pages : utiliser « Purge all » de l'onglet Page Cache.

## 3. API et ligne de commande

- **API** (portées `git:read` et `git:write` ; une clé de client ne voit que ses sites) : routes sous `/api/v1/sites/{site}/git`, détaillées dans `doc_api.md` et dans la documentation servie par le panneau (`/api/docs/`). Connexion, mise à jour, retour arrière et changement de branche sont des tâches (réponse 202).
- **`wpanelctl`** (root seulement) : `site:git:status`, `site:git:key:create`, `site:git:key:show`, `site:git:key:delete`, `site:git:connect`, `site:git:branches`, `site:git:branch`, `site:git:pull`, `site:git:rollback`, `site:git:log`, `site:git:disconnect`, `site:git:commands` (affiche les commandes après la mise à jour ; `--set` les lit sur l'entrée standard, `--clear` les retire).
  - La passphrase n'est jamais une option de la ligne de commande : elle se lit sur l'entrée standard, sans écho sur un terminal.
  - Le retour arrière et la déconnexion montrent un aperçu, puis demandent `yes` sur un terminal ou `--yes`.

```sh
wpanelctl site:git:key:create --domainName=www.example.com --name=github_www
wpanelctl site:git:connect --domainName=www.example.com --provider=github --private \
  --url=git@github.com:owner/site.git --directory=htdocs/www.example.com --key=github_www
wpanelctl site:git:pull --domainName=www.example.com
wpanelctl site:git:rollback --domainName=www.example.com --yes
```

Pour un serveur personnel, la première connexion échoue en affichant les empreintes. On la relance avec `--hostKey=SHA256:…` une fois l'empreinte vérifiée.

## 4. Sécurité

### 4.1 Ce que le module garantit

- **Git ne tourne jamais en root.**
  - `w3panel-root module git run` relit lui-même le compte et le dossier personnel du site ; il ne croit pas le panneau.
  - Il lance git par `systemd-run` sous l'uid et le gid du site, dans la tranche `user-<uid>.slice` (limites de ressources du site), avec un délai maximal et `NoNewPrivileges`.
- **Dossier** : ouvert par root sans suivre de lien (`openat2`, `RESOLVE_BENEATH`). Un `.git` en fichier (`gitdir:` ailleurs) n'est jamais suivi.
- **Git durci à chaque appel** :
  - hooks, fsmonitor, aide aux identifiants et demande de mot de passe neutralisés ;
  - protocoles `file` et `ext` refusés, sous-modules jamais suivis ;
  - configuration du système et du compte ignorée ;
  - `core.fileMode=false` : la passe de nuit des droits retire des bits d'exécution, et git ne doit pas les voir comme des modifications. Vérifié sur VM : un `chmod` ne bloque pas la mise à jour.
- **Commandes** : arguments séparés, jamais de shell, `--` devant toute URL ou référence. Aucune commande destructrice : ni `reset --hard`, ni `clean`, ni `push`, ni `-f`. Le test `TestNoDestructiveGit` le vérifie dans le code.
- **URL** :
  - formats acceptés : `https://`, `ssh://` ou `user@host:path` ;
  - formats refusés : `file://`, `ext::`, `git://`, `http://`, une adresse IP écrite, un identifiant dans une URL HTTPS, une option déguisée ;
  - root résout l'hôte, refuse une adresse non publique, et git se connecte à l'adresse contrôlée. Une réponse DNS qui change entre le contrôle et la connexion ne contourne donc pas ce contrôle.
- **Clés d'hôte** :
  - celles de GitHub, GitLab.com et Bitbucket sont épinglées dans le module ;
  - celle d'un serveur personnel est acceptée explicitement, puis gardée pour ce site ;
  - une clé d'hôte qui change fait refuser l'opération (vérifié sur VM).
- **Clé privée** :
  - chiffrée en base par le secret de l'application, et en plus par la passphrase s'il y en a une ;
  - jamais écrite en clair sur un disque ;
  - confiée à l'unité de l'opération par `LoadCredential` de systemd, depuis un dossier root en `/run` effacé après chaque commande (vérifié sur VM : rien ne reste) ;
  - jamais envoyée au navigateur, ni rendue par l'API, ni écrite dans un journal. La passphrase n'apparaît ni dans le journal système ni dans la liste des processus (vérifié sur VM).
- **Accès** : contrôlé à chaque requête, avec les mêmes règles que les autres onglets d'un site. Un client n'agit que sur ses sites, dans le panneau comme dans l'API.
- **Verrou du site** : toute opération qui écrit passe sous le verrou commun au panneau, à l'API et à `wpanelctl`.
- **Commandes après la mise à jour** (G-403) : lancées par `w3panel-root module git run` (opération `commands`), qui relit le compte, refuse un dossier qui sort du dossier du site (liens résolus) et des commandes non normalisées, puis passe par `systemd-run` sous l'uid et le gid du site, dans sa tranche, avec le confinement de la console : `NoNewPrivileges`, système en lecture seule sauf le dossier du site, `/home` réduit à ce dossier, ni périphériques, ni espaces de noms, aucune capacité, service de métadonnées de l'hébergeur injoignable (`internal/siteshell`). Elles ne donnent rien de plus que le compte du site n'ait déjà (PHP, cron) : le risque est qu'un administrateur ou un gestionnaire y écrive une commande dangereuse pour le site lui-même.

### 4.2 Limite acceptée : la clé est lisible par le compte du site pendant une opération

Le PHP du site, ses tâches cron et ses sessions SSH tournent sous le même compte que git. Pendant une opération réseau (essai d'accès, clone, mise à jour, liste des branches), la clé privée **déchiffrée** se trouve dans `/run/credentials/run-…/key`. systemd la rend lisible à l'uid du site par une ACL.

- **Essai sur les deux VM** (G-338) : la clé a été lue par le compte du site, en direct et par `/proc/<pid de git ou ssh>/root/run/credentials/…`. Un script PHP du site l'a lue par `shell_exec` 126 fois sur 150 requêtes, pendant quatre listes de branches.
- **Pourquoi c'est accepté** (décision de l'utilisateur, 2 déc. 2026) :
  - il faut déjà exécuter du code sous le compte du site ;
  - le dépôt du site est déjà lisible par ce compte (`.git` dans son dossier) ;
  - la clé conseillée est une clé de déploiement en lecture seule, propre à un seul dépôt.
- **Conséquences** :
  - un site compromis peut repartir avec sa clé et lire son dépôt ailleurs, historique compris ;
  - avec une clé de compte, il aurait accès en écriture à tous les dépôts du compte : n'en jamais utiliser ;
  - la passphrase protège la clé au repos (base, sauvegardes), mais pas pendant une opération.
- **Ce qui protège en partie** : `/run/credentials` est masqué dans l'espace de montage de l'unité PHP-FPM du site. Le chemin direct échoue donc depuis PHP, mais pas le passage par `/proc/<pid>/root`.
- **Correction envisagée, non retenue pour l'instant** : faire le réseau sous un uid jetable de systemd (`DynamicUser`), dans un miroir du dépôt hors du dossier du site, et ne laisser au compte du site que les opérations locales depuis ce miroir.

## 5. Limites

1. **Opérations synchrones dans le panneau** : la requête reste ouverte jusqu'à 15 min pour un clone et 5 min pour un fetch. Il n'y a pas de suivi par `taskstate`. L'API, elle, lance des tâches.
2. **Délais fixes** : 30 s pour un essai d'accès, 5 min pour un fetch, 15 min pour un clone. Ils ne se règlent pas.
3. **Un dépôt par site.** Pas de jeton HTTPS pour un dépôt privé : la connexion se fait en SSH avec une clé du site.
4. **Serveur Git sur un réseau privé** : il n'est permis que par son nom, dans Modules > Git. Ce nom peut alors se résoudre vers une adresse RFC 1918 ou fc00::/7, jamais vers le bouclage ni le lien local (métadonnées du nuage).
5. **Un serveur personnel derrière un proxy HTTP comme Cloudflare** n'est pas joignable en SSH par son nom public. Il lui faut un nom qui pointe directement vers la machine.
6. **Retour arrière** : seuls les fichiers suivis par Git reviennent en arrière. Ni la mise à jour ni le retour arrière ne purgent le cache de pages.
7. **`wpanelctl site:git:*`** : réservé à root, pas au compte d'un site.
8. **Pas encore vus dans un navigateur sur une VM** : assistant de connexion, cartes de l'onglet, pages de retour arrière et de branche, réglages. Leur logique est la même que celle de `wpanelctl`, essayée sur les VM, et des tests du panneau les couvrent.
9. **Commandes après la mise à jour** (G-403) : la marque « en cours » est gardée dans la mémoire du panneau. Un redémarrage du panneau pendant les commandes perd leur résultat dans l'historique, mais les commandes continuent jusqu'à leur fin ou jusqu'aux 10 minutes. Le verrou du site n'est pas tenu pendant qu'elles tournent : les autres onglets du site (réglages, sauvegardes) restent utilisables, et seules les opérations Git attendent. Une mise à jour faite par `wpanelctl` n'est pas vue par cette marque (la commande attend la fin des commandes).
10. **Non essayé sur VM** : un Gitea ou Forgejo, dont l'installation a été refusée par le contrôle des actions. Le cas « serveur personnel » a été essayé avec un serveur SSH et `git-shell`.

## 6. Essais sur les deux VM (2 déc. 2026, G-338)

Paquet candidat 0.10.0 + module Git (`build/candidat-g338/`) installé sur adebian (Debian 13, git 2.47.3, sudo) et aubuntu (Ubuntu 26.04, git 2.53.0, sudo-rs). Opérations faites par `wpanelctl`.

| Cas | Debian 13 | Ubuntu 26.04 |
|---|---|---|
| GitHub public HTTPS (`octocat/Hello-World`, branche `master`) | clone | — |
| GitLab public HTTPS | clone dans `app` | clone dans la racine web |
| Bitbucket public HTTPS | clone | — |
| GitHub privé SSH, clé de déploiement en lecture seule (dépôt jetable, branche par défaut `production`) | clone, page servie, à jour, mise à jour, retour arrière (aperçu puis `--yes`), réapplication, fichier suivi modifié refusé, branche `develop` puis retour, historique | clone, mise à jour, retour arrière, réapplication, changements de branche |
| GitHub, GitLab, Bitbucket en SSH avec une clé non ajoutée | clé d'hôte épinglée acceptée, refus d'accès expliqué | — |
| Serveur personnel (`ssh://`, `git-shell` sur aubuntu) avec une clé à passphrase | empreintes présentées, connexion avec `--hostKey`, passphrase fausse ou absente refusée, clé d'hôte changée refusée | (serveur) |
| `LoadCredential` sous l'uid du site | dossier vidé après chaque commande | idem |
| Clé lisible par le compte du site pendant une opération | oui (§4.2) | oui, y compris depuis PHP |
| Refus de saisie : URL d'un autre fournisseur, dépôt public en SSH, dossier `.ssh`, dossier non vide sans confirmation | refusés | — |
