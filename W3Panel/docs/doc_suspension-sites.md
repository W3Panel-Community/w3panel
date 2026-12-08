# Suspension d'un site

Un administrateur suspend un site : tous ses domaines répondent **HTTP 503** avec une page de maintenance commune, en HTTP et en HTTPS. Rien d'autre ne s'arrête. La réactivation remet le site tel qu'il était. Décision G-412.

## Où

- **Panneau** : liste des sites, bouton « Suspend » ou « Reactivate » (administrateur seulement), avec confirmation. Le badge « Suspended » apparaît dans la liste, et un bandeau sur les pages du site, pour tous les rôles ; le gestionnaire de sites et le client n'ont pas de bouton.
- **API** : `POST /api/v1/sites/{site}/suspend` et `POST /api/v1/sites/{site}/reactivate`, clés d'administrateur avec la portée `sites:write`. La fiche du site (`GET /sites/{site}`) porte `suspended`.
- **Commande** : `wpanelctl site:suspend --domainName=www.domaine.fr`, `wpanelctl site:reactivate --domainName=www.domaine.fr`.

Les deux opérations sont idempotentes : suspendre un site déjà suspendu (ou réactiver un site actif) ne change rien et le dit.

## Ce qui se passe

- Le vhost du site est réécrit avec, au début de chaque bloc `server`, un `return 503` et la page `/usr/share/w3panel/suspended/index.html`. Le modèle du vhost enregistré n'est pas modifié : le bloc est ajouté au rendu tant que le site est suspendu, et disparaît à la réactivation.
- Le changement prend effet une à deux secondes après l'action (rechargement de nginx).
- `nginx -t` contrôle la configuration avant le rechargement ; en cas d'échec, l'ancien vhost est remis et l'état du site ne change pas.
- Le défi ACME (`/.well-known/acme-challenge/`) passe : les certificats Let's Encrypt se renouvellent pendant la suspension.
- Continuent : fichiers, bases, certificats, PHP-FPM, Node.js, Python, Redis, SSH, SFTP, FTP, tâches cron, sauvegardes, antivirus.
- La sonde de disponibilité ne sonde pas un site suspendu (pas d'alerte « Site down »).
- Toute réécriture du vhost pendant la suspension (réglages, domaines, pare-feu, cache de pages, reconstruction du serveur) garde la suspension.
- Journal d'audit : `SITE_SUSPENDED`, `SITE_REACTIVATED`, avec le résultat et, en cas d'échec, l'erreur.

## La page

Un seul fichier HTML en anglais, sans script ni ressource externe, qui ne nomme ni le site, ni un compte, ni un chemin du serveur. Il est remplacé à chaque mise à jour du paquet ; le modifier à la main sur le serveur est perdu à la mise à jour suivante.
