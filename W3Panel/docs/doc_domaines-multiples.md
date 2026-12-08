# Domaines associés d'un site

Plusieurs domaines peuvent pointer vers un même site : ils sont servis par son vhost nginx, avec la même racine web et les mêmes réglages (PHP, cache, pare-feu applicatif, basic auth, Cloudflare seul). Aucun vhost n'est ajouté. Décisions : G-343 à G-348, G-361 et G-365 dans `doc_decisions.md`.

## 1. Ce qu'un site sert

| Nom | D'où il vient | Comportement |
|---|---|---|
| Domaine principal | `site.domain_name`, choisi à la création | servi ; donne son nom au dossier de la racine web créé avec le site (vhost, certificat, zone de cache et pare-feu portent le nom du compte, G-358) |
| Forme redirigée | déduite : `www.<domaine>` pour un domaine nu, le domaine nu pour `www.<domaine>` | redirigée en 301 vers le principal, comme avant |
| Domaines associés | table `w3panel_site_domain` (migration 37) | servis par le site, ou redirigés en 301 vers le principal (case par domaine) |

- Au plus **10 domaines associés** par site.
- La forme `www.` d'un domaine associé se saisit comme un domaine à part.
- **Jokers** (`*.example.org`) : permis seulement quand ACME-DNS est actif (Paramètres > ACME-DNS), car leur certificat ne s'obtient que par le DNS. Un joker couvre tous les niveaux sous sa base, mais pas la base elle-même.
- Le principal reste le premier nom de `server_name` : c'est lui que voient `$server_name` et la limite de connexions par site.

## 2. Où les gérer

- **Panneau** : carte « Domaines » de l'onglet Paramètres du site. Elle permet l'ajout, la modification (nom, redirection 301) et la suppression, et signale les noms que le certificat actif ne couvre pas. Mêmes droits que la page Certificats : quiconque a accès au site, client compris.
- **API** : `/sites/{site}/domains` (voir `doc_api.md`), avec les mêmes droits.
- **CLI** (root) : `wpanelctl site:domain:list|add|update|delete`. La CLI met le certificat à jour avant de rendre la main ; `--no-certificate` s'en passe.

Chaque changement réécrit le vhost, le fait contrôler par `nginx -t`, puis recharge nginx. Si nginx refuse, l'ancien vhost est remis et rien n'est enregistré.

## 3. Ce qui est refusé

- **Un nom déjà servi** : domaine ou forme redirigée d'un site, domaine associé d'un site (le sien compris), ou domaine du panneau. Le panneau ne nomme le site en conflit qu'à l'administrateur et au gestionnaire de sites ; un client lit « This value already exists. ».
- **Un nom pris par le joker d'un autre site.** Un nom couvert par le joker d'un autre site, ou sur lequel ce joker porte, est refusé. Inversement, un joker est refusé si sa base, ou un nom sous elle, appartient à un autre site, ou s'il couvrirait le domaine du panneau. Un site ne capte jamais les noms d'un autre.
- **Un vhost modifié à la main** qui ne contient plus `{{server_name}}`, ni la ligne `server_name <domaine>;` écrite à la création : remettre le jeton pour servir des domaines associés.
- **Les mêmes contrôles s'appliquent ailleurs.** La création d'un site et le domaine du panneau passent par le même contrôle, refait dans la transaction d'écriture : deux opérations simultanées ne peuvent pas prendre le même nom.

## 4. Certificats

- **Noms proposés** dans les pages Let's Encrypt, l'API et la CLI : domaine principal, forme redirigée, puis domaines associés. Les jokers sont exclus pour une validation HTTP.
- **Après chaque changement**, le certificat actif suit les noms du site, en arrière-plan dans le panneau et l'API :
  - auto-signé : refait avec tous les noms ;
  - Let's Encrypt : réémis (essai à blanc d'abord), par ACME-DNS si un joker est en jeu ou si le certificat en vient. La réémission compte dans la limite de 5 commandes par site en 3 heures. En cas d'échec, une notification critique est créée et le certificat reste en place ;
  - importé ou DNS-01 manuel : inchangé ; la carte signale les noms non couverts.
- **Renouvellement** : il couvre les noms du certificat en place et les domaines associés ajoutés depuis.
- **Un domaine associé qui échoue à la validation** (DNS qui ne pointe pas vers le serveur, délégation ACME-DNS absente) est écarté. Le certificat est émis pour les autres noms, et une notification d'avertissement nomme ceux écartés. Il est retenté au renouvellement suivant ou au prochain changement. Un échec du domaine principal fait échouer l'émission, comme avant.

## 5. À savoir

- **WordPress** redirige vers son adresse (`siteurl`) : un domaine associé servi directement aboutit au domaine principal tant que WordPress n'est pas réglé autrement. Même remarque pour les applications qui imposent leur nom d'hôte.
- **Cache de pages** : une entrée par nom (`$host` dans la clé) ; la purge vide toute la zone du site.
- **Sonde de disponibilité** : elle ne vérifie que le domaine principal.
- **Changer de domaine principal** (G-361) : bouton « Make primary » sur un domaine associé servi de la carte Domains, `POST /sites/{site}/domains/{name}/primary`, `wpanelctl site:domain:primary`.
  - **Effets** : le domaine associé devient le domaine principal. L'ancien, avec sa forme www ou sans www, devient domaine associé redirigé en 301 vers lui. Le certificat suit comme pour un ajout de domaine (§4).
  - **Ce qui ne change pas** : aucun fichier n'est renommé, puisqu'ils portent le nom du compte du site. Le dossier racine reste celui d'origine.
  - **Ancien nom** : les adresses du panneau sous l'ancien nom redirigent vers le nouveau ; l'API et `wpanelctl` l'acceptent pour désigner le site, sauf pour le supprimer.
  - **Exigé** : un site dont les fichiers portent le nom du compte (`wpanelctl site:names:migrate`, fait à la mise à jour) ; un domaine associé servi (pas une redirection) et pas un joker.
  - **À régler à part** : WordPress et les applications qui enregistrent leur adresse.
- **Les domaines en Unicode** se saisissent en punycode (`xn--…`).
