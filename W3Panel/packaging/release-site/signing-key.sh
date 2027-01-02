#!/bin/bash
# signing-key.sh — crée les clés Ed25519 qui signent les versions (G-503), sans root.
# Usage (depuis W3Panel/, dans un terminal) : packaging/release-site/signing-key.sh [--name NOM]
#   --name NOM   nom de la paire (défaut : w3panel-release-1) ; un nouveau nom sert à changer de clé
#   --sync       recopie seulement packaging/keys/*.pub dans le script release-site/install
# Crée deux paires : la clé courante et une clé de secours, à sortir de ce poste. Chaque clé privée
# est chiffrée par une phrase de passe (12 caractères au moins) demandée au terminal ; elle n'est
# jamais écrite en clair. Dossier : ~/.config/w3panel-signing (0700).
# Les clés publiques vont dans packaging/keys/ et dans release-site/install (à commiter).
set -euo pipefail

cd "$(dirname "$0")/../.."
readonly KEYS="$PWD/packaging/keys"
readonly INSTALL="$PWD/packaging/release-site/install"
readonly DIR=${W3PANEL_SIGNING_DIR:-$HOME/.config/w3panel-signing}

die() { echo "signing-key : $*" >&2; exit 1; }

name=w3panel-release-1 sync=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) name=${2:?--name demande un nom}; shift 2 ;;
    --sync) sync=1; shift ;;
    -h | --help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "option inconnue : $1 (voir --help)" ;;
  esac
done
[[ $name =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "nom invalide : $name (minuscules, chiffres, tirets)"

# sync_install : bloc des clés de release-site/install réécrit d'après packaging/keys/*.pub.
sync_install() {
  local block="" f
  for f in "$KEYS"/*.pub; do
    [[ -f $f ]] || continue
    block+="  $(grep -v '^-----' "$f" | tr -d '\n') # $(basename "$f")"$'\n'
  done
  BLOCK=$block awk '
    /^# clés : début/ { print; print "readonly RELEASE_KEYS=("; printf "%s", ENVIRON["BLOCK"]; print ")"; skip = 1; next }
    /^# clés : fin/ { skip = 0; seen = 1 }
    !skip { print }
    END { exit !seen }' "$INSTALL" >"$INSTALL.tmp.$$" || { rm -f "$INSTALL.tmp.$$"; die "bloc des clés introuvable dans $INSTALL"; }
  chmod --reference="$INSTALL" "$INSTALL.tmp.$$" && mv -f "$INSTALL.tmp.$$" "$INSTALL"
}

if [[ -n $sync ]]; then
  sync_install
  exit 0
fi

# ask <clé> : phrase de passe demandée deux fois, rendue dans $pass.
ask() {
  local again
  IFS= read -rsp "Phrase de passe de $1 (12 caractères au moins) : " pass; echo
  ((${#pass} >= 12)) || die "phrase de passe trop courte : rien n'a été créé"
  IFS= read -rsp "Encore une fois : " again; echo
  [[ $pass == "$again" ]] || die "les deux saisies diffèrent : rien n'a été créé"
}

# free <nom> <dossier> : aucune clé de ce nom, rien n'est jamais écrasé.
free() {
  [[ ! -e $2/$1.key ]] || die "$2/$1.key existe déjà : refus de l'écraser"
  [[ ! -e $KEYS/$1.pub ]] || die "$KEYS/$1.pub existe déjà : choisir un autre --name"
}

# create <nom> <dossier> <phrase de passe> : clé privée chiffrée (PBKDF2, 2 millions de tours, AES-256) et clé
# publique. La clé en clair ne passe que par un tube ; la phrase de passe, jamais en argument.
create() {
  local key="$2/$1.key" pass=$3
  (umask 077 && openssl genpkey -algorithm ed25519 |
    openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 2000000 -passout fd:3 -out "$key.tmp" 3< <(printf '%s\n' "$pass"))
  openssl pkey -in "$key.tmp" -passin fd:3 -pubout -out "$KEYS/$1.pub" 3< <(printf '%s\n' "$pass")
  mv -- "$key.tmp" "$key"
  echo "Clé privée : $key"
  echo "Empreinte de $1.pub : $(openssl pkey -pubin -in "$KEYS/$1.pub" -outform DER | sha256sum | cut -d' ' -f1)"
}

free "$name" "$DIR"
free "$name-backup" "$DIR/secours"
ask "$name"
main_pass=$pass
ask "$name-backup"
install -d -m 0700 "$DIR" "$DIR/secours"
create "$name" "$DIR" "$main_pass"
create "$name-backup" "$DIR/secours" "$pass"
sync_install
cat <<FIN

À faire maintenant :
  1. copier $DIR/$name.key hors de ce poste (sauvegarde) ;
  2. déplacer $DIR/secours/$name-backup.key hors de ce poste (clé USB, coffre) : elle ne sert que
     si la première clé est perdue ou volée ;
  3. commiter packaging/keys/ et packaging/release-site/install.
FIN
