# Accès de nginx à un site par ACL POSIX, et modes du site. Script fixe, lancé sous le compte
# du site (le propriétaire d'un fichier peut en régler les ACL : le noyau interdit de toucher
# autre chose). Rien n'est inséré dans ce texte : tout arrive en arguments.
#   $1 compte de nginx ; $2 dossier du site ; $3 « 1 » : site strict (640 et 750), « 0 » : site
#   qui a encore des comptes dans son groupe (modes laissés tels quels) ; $4… chemins publics,
#   relatifs au dossier du site (la racine web d'abord).
# Peut être relancé sans effet. « -n » partout : le masque n'est jamais recalculé, nginx reçoit
# au plus ce que le mode de l'élément laissait au groupe (un fichier en 600 reste fermé).
# Dossiers privés .ssh et .gnupg, où qu'ils soient (demande de l'utilisateur du 25 nov. 2026 :
# « .ssh doit être en 700 ») : jamais ramenés en 750, toujours en 700 et leurs fichiers en 600,
# sans aucune ACL nommée ; ce qui y naît naît en 600 et 700.
set -euo pipefail
web=$1 home=$2 strict=$3
shift 3
cd -- "$home"
# Éléments d'un autre propriétaire (fichier root, reste d'un compte supprimé : G-259,
# LP-AUDIT-179) : le compte du site ne peut ni changer leurs droits ni leurs ACL. Ils sont
# passés partout (« -user », own) et comptés à la fin, au lieu d'arrêter la pose avant les
# ACL de nginx (un seul fichier étranger faisait échouer la passe de nuit pour tout le site).
me=$(id -u)
own() { [ "$(stat -c %u -- "$1")" = "$me" ]; }
# Essai sur un fichier témoin : si le système de fichiers refuse les ACL, le script s'arrête
# ici, sans avoir rien changé au site, avec le code 3 (G-260) : seul ce code fait revenir un
# nouveau site au modèle par groupe.
probe=".w3panel-acl-$$"
trap 'rm -f -- "$probe"' EXIT
: > "$probe"
setfacl -n -m "u:$web:r--" "$probe" || exit 3
rm -f -- "$probe"
if [ "$strict" = 1 ]; then
  # Plafond 640 pour les fichiers et 750 pour les dossiers (règle de l'utilisateur du 25 nov.
  # 2026) : les droits ne font que baisser, jamais monter. Un fichier en 600 ou 400, un dossier en
  # 700 restent tels quels ; 644 devient 640, 755 devient 750. Fichiers : ni exécution ni
  # écriture pour le groupe, rien pour les autres, ni setuid ni setgid, et pas d'exécution pour
  # le propriétaire, sauf dans les zones d'exécution (G-251, l'utilisateur retire « 640 partout,
  # sans exception ») : ~/.nvm, node_modules, dossiers bin et .bin (venv/bin, vendor/bin,
  # ~/.local/bin), où le propriétaire seul garde son bit d'exécution (740 au plus) ; sans elles,
  # node, les virtualenv et les binaires de node_modules ne démarrent plus. Dossiers : ni écriture
  # pour le groupe, rien pour les autres. Avant toute ACL : chmod agit alors sur les vrais droits
  # du groupe, pas sur un masque. Puis plafond à la naissance : 640 et 750.
  find . -type d \( -name .ssh -o -name .gnupg -o -path ./.nvm -o -name node_modules -o -name bin -o -name .bin \) -prune \
    -o -type f -user "$me" \( -perm /0137 -o -perm /6000 \) -exec chmod u-x,g-wx,o=,ug-s {} +
  find . -type d \( -name .ssh -o -name .gnupg \) -prune -o -type d \( -path ./.nvm -o -name node_modules -o -name bin -o -name .bin \) -prune -print0 |
    while IFS= read -r -d '' zone; do
      find "$zone" -type f -user "$me" \( -perm /037 -o -perm /6000 \) -exec chmod g-wx,o=,ug-s {} +
    done
  find . -type d \( -name .ssh -o -name .gnupg \) -prune -o -type d -user "$me" -perm /027 -exec chmod g-w,o= {} +
  find . -type d \( -name .ssh -o -name .gnupg \) -prune -o -type d -user "$me" -exec setfacl -n -m d:u::rwx,d:g::r-x,d:o::--- {} +
fi
if own .; then setfacl -n -m "u:$web:--x" .; fi
# Traversée des dossiers qui mènent à chaque chemin public.
for path in "$@"; do
  IFS=/ read -ra parts <<< "$path"
  p=.
  for ((i = 0; i < ${#parts[@]} - 1; i++)); do
    p="$p/${parts[i]}"
    if own "$p"; then setfacl -n -m "u:$web:--x" "$p"; fi
  done
done
# Lecture des chemins publics, sans suivre de lien ; ACL par défaut de leurs dossiers.
entry="d:u:$web:r-x"
[ "$strict" = 1 ] && entry="$entry,d:m::r-x"
for path in "$@"; do
  if [ -L "$path" ]; then
    continue
  elif [ -d "$path" ]; then
    find "$path" -user "$me" \( -type f -o -type d \) -exec setfacl -n -m "u:$web:rX" {} +
    find "$path" -type d -user "$me" -exec setfacl -n -m "$entry" {} +
  elif [ -f "$path" ] && own "$path"; then
    setfacl -n -m "u:$web:r--" "$path"
  fi
done
# Dossiers privés, en dernier (une entrée de nginx posée plus haut dans une racine web est
# retirée) : ni lien suivi, ni rien d'autre que les vrais fichiers et dossiers. Les modes du
# groupe et des autres sont fermés, ceux du propriétaire jamais touchés. Un élément d'un autre
# compte (reste d'un ancien compte) ne peut pas être changé par le compte du site : il est
# passé, sans faire échouer la pose des droits de nginx.
find . -type d \( -name .ssh -o -name .gnupg \) -prune -print0 | while IFS= read -r -d '' priv; do
  find "$priv" -user "$(id -u)" \( -type f -o -type d \) -exec setfacl -b {} + || true
  find "$priv" -user "$(id -u)" \( -type f -o -type d \) -perm /077 -exec chmod go= {} + || true
  find "$priv" -user "$(id -u)" -type d -exec setfacl -n -m d:u::rwx,d:g::---,d:o::--- {} + || true
done
# Éléments d'un autre propriétaire, laissés tels quels : comptés pour le panneau et wpanelctl.
foreign=$(find . ! -user "$me" -printf . 2>/dev/null | wc -c)
[ "$foreign" -eq 0 ] || echo "foreign=$foreign"
