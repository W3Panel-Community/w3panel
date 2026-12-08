# Glossaire de l'interface

Termes à employer dans les libellés, les messages et la documentation de W3Panel (G-275, LP-AUDIT-175). Un libellé nouveau reprend ces termes ; un écart se corrige dans le gabarit et dans `messages.fr.xlf` en même temps.

| Terme (anglais, source) | Français | Sens | À éviter |
|---|---|---|---|
| SSH / FTP | SSH / FTP | Onglet du site et onglet de Paramètres qui règlent les connexions. Espaces autour de la barre. | « SSH/FTP », « SSH-FTP » |
| SSH/SFTP | SSH/SFTP | Connexion du compte du site par SSH ou SFTP (une seule case, un seul mot de passe). Sans espaces : c'est un seul accès. | « SSH / SFTP » |
| site account, Site User | compte du site ; « Compte UNIX » pour le bloc de l'onglet SSH / FTP (nom choisi le 25 nov. 2026) | Le compte Linux du site : il possède les fichiers, fait tourner PHP et seul se connecte en SSH/SFTP. | « utilisateur SSH », « utilisateur du site » |
| %proto% (FTPS ou FTP) | %proto% | Protocole de transfert du site : FTPS si le site exige le chiffrement, FTP s'il est en clair. Tout libellé qui parle des comptes de transfert d'un site prend `%proto%`, jamais « FTPS » en dur. | « FTPS » affiché pour un site en FTP en clair |
| FTPS account | compte FTPS (compte %proto%) | Compte de transfert sans compte Linux : le principal `<compte>.ftp` et jusqu'à 19 autres, chacun dans un dossier. | « utilisateur FTP » |
| legacy accounts | anciens comptes | Comptes SSH, SFTP ou FTP créés avant la 0.6.8, gardés jusqu'à la conversion du site. | — |
| convert to 640 / 750 | convertir en 640 / 750 | Passage d'un ancien site au compte unique et aux droits 640 et 750. | — |

Phrases : les noms, nombres et chemins passent en paramètres (`%user%`, `%count%`, `%directory%`, `%proto%`), jamais dans le texte avant la traduction ; `TestTemplatesTranslateLiterals` et `TestGoTranslatesNoBuiltPhrase` le contrôlent (G-274).
