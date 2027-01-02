#!/bin/bash
# publish-release.sh — publie la version construite (build/deb) sur le site de distribution
# w3panel.siladel.fr (décision G-053), sans root (dossier préparé par setup-vhost.sh).
# Usage (depuis W3Panel/) : packaging/release-site/publish-release.sh [options]
#   --force        remplace une version déjà publiée dont les fichiers diffèrent
#   --no-latest    publie sans en faire la dernière version (LATEST inchangé)
#   --force-without-ci  publie sans le contrôle de la CI (à éviter)
# Avant tout (TST-3, G-378) : la copie de travail de W3Panel/ doit être propre, le tag
# w3panel-v<version> poussé sur GitHub (commit filtré) doit porter le même W3Panel/ que HEAD,
# et la CI de ce commit doit avoir réussi. gh doit être connecté.
# Copie dans release/<version>/ les deux paquets, w3panel-install, install, SHA256SUMS et sa
# signature (écrits par sign-release.sh ; empreintes et signature vérifiées avant copie), met à
# jour le script d'amorçage release/install, puis LATEST.
# Chaque fichier est écrit sous un nom temporaire puis renommé : un téléchargement en cours ne
# voit jamais un fichier à moitié copié.
set -euo pipefail

cd "$(dirname "$0")/../.."
readonly OUT="$PWD/build/deb"
readonly RELEASE=${W3PANEL_RELEASE_DIR:-/var/www/w3panel.siladel.fr/htdocs/release}
version=$(tr -d ' \n' <packaging/VERSION)

die() { echo "publish-release : $*" >&2; exit 1; }
force="" latest=1 ci=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --force) force=1; shift ;;
    --no-latest) latest=""; shift ;;
    --force-without-ci) ci=""; shift ;;
    -h | --help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "option inconnue : $1 (voir --help)" ;;
  esac
done

# check_ci : code publié = code essayé par une CI verte (TST-3, G-378). La 0.20.0 était partie
# avec une CI rouge : les paquets sont construits sur ce poste, où des essais sont sautés (nginx
# absent). Le tag est sur le commit filtré : on compare l'arbre W3Panel/, que l'export garde
# tel quel, puis on demande les exécutions réussies de la CI pour ce commit.
readonly REPO=${W3PANEL_GITHUB_REPO:-W3Panel-Community/w3panel}
check_ci() {
  command -v gh >/dev/null || die "gh absent : la CI ne peut pas être vérifiée (--force-without-ci pour passer outre)"
  [[ -z $(git status --porcelain -- .) ]] || die "W3Panel/ contient des modifications non commitées : la version construite n'est pas celle du commit"
  local tag=w3panel-v$version sha tree mine runs
  sha=$(gh api "repos/$REPO/commits/$tag" --jq .sha) || die "tag $tag introuvable sur GitHub : le poser et le pousser sur le commit filtré d'abord"
  tree=$(gh api "repos/$REPO/git/commits/$sha" --jq .tree.sha) || die "commit $sha illisible sur GitHub"
  tree=$(gh api "repos/$REPO/git/trees/$tree" --jq '.tree[] | select(.path == "W3Panel") | .sha') || die "arbre de $sha illisible sur GitHub"
  mine=$(git rev-parse HEAD:W3Panel)
  [[ $tree == "$mine" ]] || die "le tag $tag ne porte pas le code de HEAD (W3Panel/ différent) : refaire l'export filtré et le tag"
  runs=$(gh api "repos/$REPO/actions/runs?head_sha=$sha&status=success" --jq .total_count) || die "état de la CI illisible"
  [[ $runs -gt 0 ]] || die "pas de CI verte pour $tag ($sha) : attendre sa fin (gh run list -R $REPO --commit $sha) ou la corriger"
  echo "CI verte pour $tag ($sha)"
}
if [[ -n $ci ]]; then
  check_ci
else
  echo "publish-release : contrôle de la CI sauté (--force-without-ci)" >&2
fi

[[ -d $RELEASE && -w $RELEASE ]] || die "$RELEASE absent ou non modifiable : lancer d'abord sudo packaging/release-site/setup-vhost.sh"
files=("w3panel_${version}_amd64.deb" "w3panel_${version}_arm64.deb" w3panel-install install SHA256SUMS SHA256SUMS.sig)
for f in "${files[@]}"; do
  [[ -f $OUT/$f ]] || die "$OUT/$f manquant : lancer packaging/build-deb.sh puis packaging/release-site/sign-release.sh"
done
(cd "$OUT" && sha256sum --quiet -c SHA256SUMS) || die "empreintes incorrectes dans $OUT"
for f in "${files[@]:0:4}"; do
  grep -q "  $f\$" "$OUT/SHA256SUMS" || die "$f absent de SHA256SUMS"
done

cmp -s packaging/release-site/install "$OUT/install" || die "install a changé depuis la signature : relancer packaging/release-site/sign-release.sh"
signed=""
for pub in packaging/keys/*.pub; do
  [[ -f $pub ]] || continue
  openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$OUT/SHA256SUMS" -sigfile "$OUT/SHA256SUMS.sig" >/dev/null 2>&1 && signed=1
done
[[ -n $signed ]] || die "SHA256SUMS n'est signé par aucune clé de packaging/keys/ : lancer packaging/release-site/sign-release.sh"

# put <source> <destination> <mode> : copie atomique.
put() { cp -- "$1" "$2.tmp.$$" && chmod "$3" "$2.tmp.$$" && mv -f -- "$2.tmp.$$" "$2"; }

dest=$RELEASE/$version
if [[ -d $dest ]]; then
  same=1
  for f in "${files[@]}"; do cmp -s "$OUT/$f" "$dest/$f" || same=""; done
  if [[ -z $same && -z $force ]]; then
    die "la version $version est déjà publiée avec d'autres fichiers (--force pour la remplacer)"
  fi
fi
mkdir -p -m 0755 "$dest"
for f in "${files[@]}"; do put "$OUT/$f" "$dest/$f" 0644; done
put packaging/release-site/install "$RELEASE/install" 0644
if [[ -n $latest ]]; then
  printf '%s\n' "$version" >"$RELEASE/LATEST.tmp.$$" && chmod 0644 "$RELEASE/LATEST.tmp.$$" && mv -f "$RELEASE/LATEST.tmp.$$" "$RELEASE/LATEST"
fi
echo "W3Panel $version publiée dans $dest${latest:+ (dernière version)}"
echo "Installation : curl -fsSL https://w3panel.siladel.fr/release/install | sudo bash"
