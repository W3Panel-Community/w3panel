# Remise en état unique (G-251) : la 0.6.8 retirait le bit d'exécution de tous les fichiers d'un
# site converti, binaire node de ~/.nvm compris. Lancé sous le compte du site, dans son dossier
# ($1) : dans les zones d'exécution (~/.nvm, node_modules, dossiers bin et .bin), les vrais
# exécutables (« #! » en tête ou binaire ELF) retrouvent l'exécution pour le propriétaire seul ;
# rien d'autre n'est touché, et les dossiers .ssh et .gnupg sont passés.
set -euo pipefail
cd -- "$1"
find . -type d \( -name .ssh -o -name .gnupg \) -prune -o -type d \( -path ./.nvm -o -name node_modules -o -name bin -o -name .bin \) -prune -print0 |
  while IFS= read -r -d '' zone; do
    find "$zone" -type f ! -perm -u+x -print0 | while IFS= read -r -d '' f; do
      head=$(head -c 4 -- "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n') || continue
      case "$head" in
        2321*|7f454c46) chmod u+x -- "$f" ;;
      esac
    done
  done
