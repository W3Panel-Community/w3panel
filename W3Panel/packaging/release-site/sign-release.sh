#!/bin/bash
# sign-release.sh — écrit et signe SHA256SUMS de la version construite (G-503), sans root.
# Usage (depuis W3Panel/, dans un terminal) : packaging/release-site/sign-release.sh [options]
#   --published   signe les SHA256SUMS des versions déjà en ligne qui n'ont pas de signature
#                 valable (après un changement de clé aussi) ; aucun autre fichier n'est touché
#   --key FICHIER clé privée (défaut : ~/.config/w3panel-signing/w3panel-release-1.key)
# Sans --published : copie release-site/install dans build/deb, écrit SHA256SUMS (les deux
# paquets, w3panel-install, install) et SHA256SUMS.sig. La phrase de passe est demandée une fois.
# Chaque signature est contrôlée tout de suite avec les clés publiques de packaging/keys/.
set -euo pipefail

cd "$(dirname "$0")/../.."
readonly OUT="$PWD/build/deb"
readonly RELEASE=${W3PANEL_RELEASE_DIR:-/var/www/w3panel.siladel.fr/htdocs/release}
version=$(tr -d ' \n' <packaging/VERSION)

die() { echo "sign-release : $*" >&2; exit 1; }
published="" key=${W3PANEL_SIGNING_DIR:-$HOME/.config/w3panel-signing}/w3panel-release-1.key
while [[ $# -gt 0 ]]; do
  case "$1" in
    --published) published=1; shift ;;
    --key) key=${2:?--key demande un fichier}; shift 2 ;;
    -h | --help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "option inconnue : $1 (voir --help)" ;;
  esac
done
[[ -f $key ]] || die "clé privée absente : $key (packaging/release-site/signing-key.sh)"

# signed <dossier> : SHA256SUMS.sig valable pour une des clés de packaging/keys/.
signed() {
  local pub
  [[ -f $1/SHA256SUMS.sig ]] || return 1
  for pub in packaging/keys/*.pub; do
    [[ -f $pub ]] || continue
    openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$1/SHA256SUMS" -sigfile "$1/SHA256SUMS.sig" >/dev/null 2>&1 && return 0
  done
  return 1
}

dirs=()
if [[ -n $published ]]; then
  for d in "$RELEASE"/*/; do
    d=${d%/}
    [[ $(basename "$d") =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -f $d/SHA256SUMS ]] || continue
    signed "$d" && continue
    (cd "$d" && sha256sum --quiet -c SHA256SUMS) || die "$d : fichiers différents de SHA256SUMS, rien n'a été signé"
    dirs+=("$d")
  done
  [[ ${#dirs[@]} -gt 0 ]] || { echo "Toutes les versions en ligne sont déjà signées."; exit 0; }
else
  files=("w3panel_${version}_amd64.deb" "w3panel_${version}_arm64.deb" w3panel-install)
  for f in "${files[@]}"; do
    [[ -f $OUT/$f ]] || die "$OUT/$f manquant : lancer packaging/build-deb.sh"
  done
  install -m 0644 packaging/release-site/install "$OUT/install"
  rm -f -- "$OUT/SHA256SUMS.sig"
  (cd "$OUT" && sha256sum "${files[@]}" install >SHA256SUMS)
  dirs=("$OUT")
fi

IFS= read -rsp "Phrase de passe de $(basename "$key") : " pass; echo
for d in "${dirs[@]}"; do
  tmp=$d/SHA256SUMS.sig.tmp.$$
  openssl pkeyutl -sign -inkey "$key" -passin fd:3 -rawin -in "$d/SHA256SUMS" -out "$tmp" 3< <(printf '%s\n' "$pass") 2>/dev/null ||
    { rm -f -- "$tmp"; die "signature impossible (phrase de passe ?) : $d"; }
  chmod 0644 "$tmp" && mv -f -- "$tmp" "$d/SHA256SUMS.sig"
  signed "$d" || { rm -f -- "$d/SHA256SUMS.sig"; die "cette clé n'est pas dans packaging/keys/ : $d non signé"; }
  echo "Signé : $d/SHA256SUMS"
done
