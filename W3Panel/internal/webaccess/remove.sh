# Retrait des ACL de nginx d'un site (retour au modèle où nginx est membre du groupe du site).
# Script fixe, lancé sous le compte du site. $1 compte de nginx ; $2 dossier du site.
# « -n » : le masque reste tel quel, les modes ne changent pas (sans lui, un fichier né en 640
# passait en 650).
set -euo pipefail
web=$1 home=$2
cd -- "$home"
setfacl -R -P -n -x "u:$web" .
find . -type d -exec setfacl -n -x "d:u:$web" {} +
