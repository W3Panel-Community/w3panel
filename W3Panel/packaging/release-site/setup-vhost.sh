#!/bin/bash
# setup-vhost.sh — met en place le site de distribution w3panel.siladel.fr sur la machine de
# publication (décisions G-053 et G-429) : dossiers, certificat Let's Encrypt, vhost nginx. Si
# l'ancienne adresse lightpanel.siladel.fr a encore son certificat, ses versions publiées sont
# recopiées (une fois, dossier neuf vide) et elle est réduite à une redirection 301 vers la nouvelle.
# Usage (depuis W3Panel/) : sudo packaging/release-site/setup-vhost.sh
# Relançable : le certificat n'est demandé que s'il manque ; la configuration nginx est
# vérifiée (nginx -t) avant chaque rechargement, l'ancienne remise en place en cas d'échec.
# Le dossier release/ appartient à l'utilisateur qui lance sudo : publish-release.sh s'exécute
# ensuite sans root.
set -euo pipefail

readonly DOMAIN=w3panel.siladel.fr
readonly WEB=/var/www/$DOMAIN
readonly CERT=/etc/letsencrypt/live/$DOMAIN/fullchain.pem
# Ancienne adresse (avant le nom W3Panel) : redirigée, jamais supprimée.
readonly OLD_DOMAIN=lightpanel.siladel.fr
readonly OLD_WEB=/var/www/$OLD_DOMAIN
readonly OLD_CERT=/etc/letsencrypt/live/$OLD_DOMAIN/fullchain.pem
here=$(cd "$(dirname "$0")" && pwd)

die() { echo "setup-vhost : $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "à lancer avec sudo"
owner=${SUDO_USER:-}
[[ -n $owner && $owner != root ]] || die "lancer avec sudo depuis le compte qui publiera les versions"
command -v nginx >/dev/null || die "nginx absent"
command -v certbot >/dev/null || die "certbot absent"

# install_conf <fichier> [domaine] : installe la configuration du domaine (par défaut $DOMAIN),
# vérifie, recharge ; restaure sinon.
install_conf() {
  local available=/etc/nginx/sites-available/${2:-$DOMAIN} enabled=/etc/nginx/sites-enabled/${2:-$DOMAIN}
  local backup=""
  if [[ -f $available ]]; then backup=$(mktemp); cp -p "$available" "$backup"; fi
  install -m 0644 "$1" "$available"
  ln -sfn "$available" "$enabled"
  if ! nginx -t 2>&1; then
    if [[ -n $backup ]]; then mv "$backup" "$available"; else rm -f "$available" "$enabled"; fi
    die "configuration nginx refusée : ancienne configuration remise"
  fi
  [[ -z $backup ]] || rm -f "$backup"
  systemctl reload nginx
}

echo "== Dossiers"
install -d -m 0755 "$WEB" "$WEB/htdocs"
install -d -m 0755 -o "$owner" -g "$owner" "$WEB/htdocs/release"
# Catalogues des modules externes officiels (lot O7) : remplis par w3panel-modtool publish, sans root.
install -d -m 0755 -o "$owner" -g "$owner" "$WEB/htdocs/modules" "$WEB/htdocs/modules-test"
install -d -m 0750 -o root -g adm "$WEB/logs"
# Versions déjà publiées sous l'ancienne adresse : recopiées une fois, si le dossier neuf est vide
# (--version X et les anciens numéros de LATEST restent servis).
if [[ -d $OLD_WEB/htdocs/release && -z $(ls -A "$WEB/htdocs/release") ]]; then
  echo "== Versions publiées sous $OLD_DOMAIN"
  cp -a "$OLD_WEB/htdocs/release/." "$WEB/htdocs/release/"
  chown -R "$owner:$owner" "$WEB/htdocs/release"
fi

if [[ ! -f $CERT ]]; then
  echo "== Certificat Let's Encrypt"
  # Vhost provisoire, port 80 seul : sert la validation HTTP-01 avant que le certificat existe.
  tmp=$(mktemp)
  cat >"$tmp" <<CONF
server {
	listen 80;
	listen [::]:80;
	server_name $DOMAIN;
	location ^~ /.well-known/acme-challenge/ { root $WEB/htdocs; default_type text/plain; }
	location / { return 404; }
}
CONF
  install_conf "$tmp"
  rm -f "$tmp"
  certbot certonly --webroot -w "$WEB/htdocs" -d "$DOMAIN" --non-interactive --agree-tos \
    --keep-until-expiring --deploy-hook "systemctl reload nginx"
fi

echo "== Vhost nginx"
install_conf "$here/w3panel.siladel.fr.nginx"
if [[ -f $OLD_CERT ]]; then
  echo "== Redirection de $OLD_DOMAIN vers $DOMAIN"
  install -d -m 0755 "$OLD_WEB" "$OLD_WEB/htdocs"
  install -d -m 0750 -o root -g adm "$OLD_WEB/logs"
  install_conf "$here/lightpanel.siladel.fr.nginx" "$OLD_DOMAIN"
fi
echo "Site prêt : https://$DOMAIN/release/ ; publier une version : packaging/release-site/publish-release.sh"
