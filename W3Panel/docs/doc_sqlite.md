# Bases SQLite3 liées

Un site peut se servir d'une base SQLite3 : un simple fichier dans son dossier, que son application lit et écrit elle-même. Le panneau ne crée pas ces bases. Il permet de **lier** une base existante à l'onglet **Databases** du site, puis de l'ouvrir dans Adminer. Décisions : G-407 et G-408 dans `doc_decisions.md` ; limites : L386.

## 1. Lier une base

1. Onglet **Databases** du site, bouton **Link SQLite3 database**.
2. La fenêtre montre les dossiers du site, à partir de son dossier personnel (`/home/<compte>`). Seuls les dossiers et les fichiers `.sqlite`, `.sqlite3` et `.db` sont affichés.
3. Choisir le fichier, puis **Link**.

Le panneau contrôle alors le fichier, sous le compte du site :

- son chemin réel est dans le dossier du site (un lien vers un fichier hors du site est refusé ; un lien vers une base du site lie la base elle-même) ;
- c'est un fichier ordinaire, que le compte du site peut lire et modifier ;
- il commence par l'en-tête `SQLite format 3` (l'extension ne suffit pas ; un fichier vide est refusé).

Un refus donne son motif, sans chemin du serveur. Une base ne se lie qu'une fois. Un site a au plus 20 bases liées.

**Le fichier n'est jamais copié, déplacé, modifié ni supprimé** par le panneau, ni à la liaison, ni à la déliaison, ni à la suppression de la liaison. Supprimer le site supprime le fichier avec le reste du dossier du site.

Tous ceux qui ont accès au site peuvent lier et délier : administrateur, gestionnaire de sites et client. Il n'y a ni API ni commande `wpanelctl` pour ces bases.

## 2. Liste

Chaque base liée paraît :

- dans la carte **Databases** : nom du fichier, chemin dans le site, badge **SQLite3**, état, taille, boutons **Open in Adminer** et **Unlink** ;
- dans la carte **Database Users** : une ligne « compte du site », car une base SQLite n'a pas d'utilisateur. Son lien **Manage** ouvre aussi Adminer.

L'état est recalculé à chaque affichage de l'onglet, en une seule commande sous le compte du site :

| État | Sens |
|---|---|
| OK | base lisible et modifiable |
| Read Only | base que le compte du site ne peut plus modifier ; Adminer l'ouvre quand même |
| Not found | fichier supprimé ou renommé depuis la liaison |
| Outside the site | chemin devenu un lien vers l'extérieur du site |
| Not a file | dossier ou fichier spécial |
| Unreadable | le compte du site ne peut plus le lire |
| Not a SQLite database | contenu remplacé par autre chose |

Seules les bases OK et Read Only s'ouvrent dans Adminer.

## 3. Ouvrir dans Adminer

Le bouton ouvre la base dans un nouvel onglet, sans mot de passe. Adminer ne montre que cette base : pas d'autre fichier, ni création, ni renommage, ni suppression de fichier.

Ce n'est pas l'Adminer des serveurs MySQL, MariaDB et PostgreSQL : celui-là n'a pas accès à `/home` et refuse SQLite. Chaque site a son propre **Adminer SQLite**, le service `w3panel-adminer-sqlite@<compte>` :

- il tourne **sous le compte du site**, confiné comme la console : seul le dossier du site est visible et modifiable, le reste du système est en lecture seule, sans réseau, 256 Mo de mémoire au plus ;
- seul le panneau joint sa socket (`/run/w3panel-adminer-sqlite/<compte>/php-fpm.sock`, groupe `w3panel-adminer-sqlite`) ;
- il est lancé à la première liaison (à la première ouverture si l'extension SQLite3 manquait alors) et arrêté quand la dernière base du site est déliée ; il redémarre avec le serveur tant qu'une base est liée.

Il prend le même PHP que l'autre Adminer, avec l'extension SQLite3 (paquet `php<version>-sqlite3`). L'installation la pose pour chaque version de PHP ; la mise à jour l'ajoute au PHP d'Adminer s'il ne l'a pas. Sans elle, le panneau le dit à l'ouverture.

## 4. Délier

Bouton **Unlink** de la ligne, avec confirmation. Seule la ligne du panneau part : le fichier reste sur le site, inchangé.
