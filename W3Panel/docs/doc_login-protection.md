# Protection des connexions (Sécurité > Login Protection)

L'onglet **Login Protection** règle, depuis le panneau, les protections que le serveur a déjà contre les essais de mots de passe répétés : pénalités d'OpenSSH, bannissements de ProFTPD, limiteur du panneau. Il n'installe rien : ni Fail2ban, ni paquet, ni service de plus. Décisions : G-397 à G-401 dans `doc_decisions.md` ; plan : `todo_connexions.md`.

## 1. Ce qui est protégé

| Service | Mécanisme | Valeurs par défaut | Bornes |
|---|---|---|---|
| SSH / SFTP | `PerSourcePenalties` et `MaxAuthTries` d'OpenSSH | 4 essais par connexion ; 5 min de blocage par connexion qui finit sur un mot de passe raté ; 1 h au plus | 3 à 10 essais ; pénalité de 1 à 60 min ; maximum entre la pénalité et 1440 min |
| FTPS (port 21) et FTP en clair (port 2121) | `mod_ban` de ProFTPD | 5 mots de passe ratés en 10 min bannissent l'adresse 1 h | 3 à 20 échecs ; période et durée de 1 à 1440 min |
| Panneau | limiteur de connexion du panneau | 5 échecs en 15 min bloquent 1 h | 3 à 20 échecs ; fenêtre et durée de 1 à 1440 min |

- Ces valeurs sont posées à l'installation et à chaque mise à jour, sans attendre une visite de l'onglet.
- **SSH** : seuls les mots de passe ratés bloquent l'adresse ; une clé refusée ne la bloque pas. Les blocages d'une adresse qui insiste s'additionnent, jusqu'au maximum.
- **SSH, essais par connexion** : chaque clé que le client propose consomme un essai, exceptions comprises. Un agent SSH qui présente plusieurs clés avant la bonne peut atteindre la limite (« Too many authentication failures ») : d'où 3 essais au moins.
- **FTP et FTPS** ont les mêmes réglages (ProFTPD n'a qu'une règle pour ses deux serveurs), mais une adresse est bannie du seul service qu'elle a visé. Chaque connexion n'a qu'un essai de mot de passe : un client qui se trompe doit se reconnecter.
- **Panneau** : connexions ratées, codes de double authentification faux et mots de passe actuels faux sont comptés par adresse, et par compte et adresse. Un compte est aussi bloqué après 50 échecs, toutes adresses confondues ; ce plafond est fixe.
- **Exceptions sur le panneau** : une adresse en exception n'est jamais bloquée au bout de 5 essais, ni par les échecs d'autres adresses. Mais 50 échecs sur un même compte depuis des adresses en exception bloquent ce compte pour elles, pendant la durée réglée : sans ce plafond, un code de double authentification se devinerait depuis un réseau en exception.
- **nginx n'est pas dans l'onglet** (décision D7 du plan). La limite de connexion d'un site (onglet Sécurité du site) reste réglée site par site et ne tient pas compte des exceptions.

## 2. L'onglet

`/admin/security/login-protection`, administrateur seulement. Trois sous-onglets.

### Services

Une ligne par service : état et nombre d'adresses bloquées en ce moment. Un clic sur le nom ouvre la fenêtre de réglage ; FTPS et FTP ouvrent la même.

| État | Sens |
|---|---|
| Active | la protection est en place |
| Disabled | désactivée depuis le panneau |
| Modified by hand | SSH : les valeurs en vigueur (`sshd -T`) ne sont pas celles du panneau, un autre fichier du serveur les fixe (§6) |
| Unknown | le service n'a pas répondu (sshd illisible, ProFTPD arrêté) |
| Not installed | ProFTPD n'est pas installé |
| Not used | FTP : aucun site n'est en FTP en clair |

Chaque fenêtre a un bouton **Restore Defaults**.

### Exceptions

Adresses ou réseaux jamais bloqués, communs à SSH, FTP, FTPS et au panneau.

- IPv4 ou IPv6, adresse seule ou réseau (au moins /8 en IPv4, /32 en IPv6) ; pas de nom d'hôte. 100 exceptions au plus, note de 100 caractères.
- **Pas d'adresse locale** (127.0.0.1, ::1) : tous les processus du serveur la partagent, sites compris. Un administrateur que le panneau voit en 127.0.0.1 (tunnel SSH, proxy local non déclaré) n'a donc ni bandeau ni icône « mon adresse ».
- L'icône **Add my IP** remplit le champ avec l'adresse vue par le panneau.
- Tant que l'adresse de l'administrateur n'est pas une exception, un bandeau le rappelle sur les trois sous-onglets.
- Supprimer l'exception qui couvre sa propre adresse demande une confirmation.

### Adresses bloquées

Adresse, service, début et fin du blocage ; les plus récentes d'abord, 20 puis 20 de plus ; recherche sur une partie de l'adresse.

- **Unblock** : panneau, FTP et FTPS. Pour le FTP, le bannissement est levé sur les deux services à la fois.
- **Unblock and add to the exceptions** : tous les services.
- **SSH** : pas de déblocage d'une seule adresse (OpenSSH ne le permet pas). Le bouton **Clear SSH Blocks** efface tous les blocages SSH.
- Si sshd ou ProFTPD n'ont pas répondu, la page l'indique au-dessus de la liste : une liste vide ne veut alors pas dire que personne n'est bloqué.

## 3. Ce que chaque action provoque

| Action | Effet sur le serveur |
|---|---|
| Enregistrer les réglages du panneau | appliqués aussitôt, sans redémarrage |
| Enregistrer les réglages SSH | sshd relu : sessions ouvertes gardées, **blocages SSH en cours effacés** |
| Enregistrer les réglages FTP | ProFTPD redémarré : **sessions FTP ouvertes coupées**, bannissements en cours effacés |
| Ajouter ou retirer une exception | sshd relu et ProFTPD redémarré (les deux effets ci-dessus) |
| Clear SSH Blocks | sshd relu |
| Unblock (FTP, FTPS, panneau) | rien d'autre |

Un réglage est appliqué d'abord, enregistré ensuite : s'il est refusé par `sshd -t` ou `proftpd -t`, l'ancien fichier est remis et rien n'est gardé. Une exception, elle, reste enregistrée si un service n'a pas pu être mis à jour ; un avertissement le dit, et la mise à jour suivante la repose.

## 4. Fichiers et droits

Le panneau n'écrit aucun de ces fichiers lui-même : il passe par `w3panel-root`, qui revalide chaque valeur (entiers bornés, adresses et réseaux lus par `netip`), écrit de façon atomique et vérifie la configuration avant de l'appliquer.

| Fichier | Rôle |
|---|---|
| `/etc/ssh/sshd_config.d/w3panel-limits.conf` | `MaxAuthTries`, `PerSourcePenalties authfail:… max:…`, `PerSourcePenaltyExemptList` ; `PerSourcePenalties no` quand la protection est désactivée |
| `/etc/proftpd/conf.d/w3panel-limits.conf` | `BanEngine`, `BanOnEvent MaxLoginAttempts`, `MaxLoginAttempts 1`, classe `w3panel-exempt` des exceptions, socket de contrôle réservé à root (`ControlsInterval 1`) |
| `/lib/systemd/system/proftpd.service.d/w3panel.conf` | livré par le paquet : `RuntimeDirectory=proftpd`, `Restart=on-failure` |
| `/etc/apparmor.d/local/proftpd` (Ubuntu) | deux lignes pour le socket et la table de `/run/proftpd` |
| `/run/proftpd/ban.tab`, `/run/proftpd/proftpd.sock` | table des bannissements et socket de contrôle de ProFTPD |
| `/var/log/proftpd/ban.log` | journal de `mod_ban` |

Les deux fichiers `w3panel-limits.conf` sont réécrits à chaque enregistrement et à chaque mise à jour : une modification faite à la main y est perdue.

- **Réglages** : table `config`, clés `loginprotection.panel`, `loginprotection.ssh`, `loginprotection.ftp`, `loginprotection.exceptions`. Une clé absente vaut les valeurs par défaut ; une valeur illisible aussi, avec une erreur au journal.
- **Commandes root** : `w3panel-root sshd limits|effective|penalties|clear-penalties` et `w3panel-root proftpd limits|bans|permit`.
- **Journal d'audit** : `LOGIN_PROTECTION_PANEL`, `LOGIN_PROTECTION_SSH`, `LOGIN_PROTECTION_SSH_CLEAR`, `LOGIN_PROTECTION_FTP`, `LOGIN_PROTECTION_EXCEPTION_ADD`, `LOGIN_PROTECTION_EXCEPTION_DELETE`, `LOGIN_PROTECTION_UNBLOCK`.
- **Blocages** : sshd et ProFTPD gardent les leurs en mémoire, le panneau aussi. Aucun ne survit au redémarrage de son service.

## 5. En ligne de commande (root)

```
wpanelctl login-protection:apply
```

Réécrit les fichiers de SSH et de ProFTPD depuis les réglages enregistrés. `w3panel-setup` la lance à chaque installation et mise à jour ; un service en échec n'empêche pas l'autre.

Pour lire l'état sans le panneau :

```
sshd -T | grep -i -E 'maxauthtries|persourcepenalt'
ftpdctl -s /run/proftpd/proftpd.sock ban info -v
ftpdctl -s /run/proftpd/proftpd.sock permit host 203.0.113.7
```

## 6. Dépannage

- **« Too many authentication failures » en SSH.** L'agent SSH propose trop de clés avant la bonne. Côté client : `IdentitiesOnly yes` et `IdentityFile` pour ce serveur dans `~/.ssh/config`. Ou augmenter « Attempts per Connection ».
- **Bloqué en SSH.** Attendre la fin de la pénalité, ou effacer les blocages depuis le panneau (Clear SSH Blocks), ou `systemctl reload ssh` depuis la console de l'hébergeur. Ajouter ensuite son adresse aux exceptions.
- **Bloqué du panneau.** Depuis une autre adresse, débloquer la sienne dans Adresses bloquées. Sans autre accès : `systemctl restart w3panel` en SSH efface les blocages du panneau.
- **Bloqué en FTP.** Unblock dans le panneau, ou `ftpdctl … permit host <adresse>`. Le compteur d'échecs n'est pas remis à zéro : un échec de plus dans la période bannit de nouveau.
- **État « Modified by hand » (SSH).** Un fichier de `/etc/ssh/sshd_config.d/` lu avant `w3panel-limits.conf` (ordre alphabétique) fixe `MaxAuthTries` ou `PerSourcePenalties`. Le trouver : `grep -ri -E 'maxauthtries|persourcepenalt' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/`. Retirer la ligne, puis enregistrer de nouveau les réglages SSH.
- **État « Unknown » (FTP, FTPS).** ProFTPD ne répond pas : `systemctl status proftpd`, `proftpd -t`.
- **Ne jamais recharger ProFTPD à la main sur Debian 13** (`systemctl reload proftpd`) : il plante dès que `mod_ban` est actif. systemd le relance en 2 s, mais les sessions sont coupées. Utiliser `systemctl restart proftpd`.
- **Suppression du paquet** : le fichier de ProFTPD est retiré et ProFTPD redémarré (sinon il ne démarrerait plus sans la surcharge du paquet) ; celui de sshd reste, valide sans le paquet.
- **Les pages Services et Adresses bloquées mettent environ une seconde à s'ouvrir** : ProFTPD ne lit son socket de contrôle qu'une fois par seconde.

## 7. Limites

- **Liste SSH reconstruite.** sshd ne publie pas ses blocages. Le panneau les déduit du journal de `ssh.service` (25 dernières heures) : la fin affichée est une estimation (L250).
- **Pas de déblocage SSH adresse par adresse** : tout effacer, ou ajouter l'adresse aux exceptions.
- **Chaque changement efface des blocages** : une relecture de sshd efface les blocages SSH, un redémarrage de ProFTPD ses bannissements, et coupe les sessions FTP ouvertes (L383).
- **Pas de bannissement commun** : une adresse bloquée en SSH ne l'est pas en FTP ni sur le panneau.
- **Mêmes réglages pour FTPS et FTP en clair** (L383).
- **nginx** : hors de l'onglet, exceptions non prises en compte (§1).
