#!/bin/bash
# stage-rules.sh — règles du pare-feu applicatif (lot W1) mises en place dans l'arbre du paquet.
# Usage (depuis W3Panel/) : packaging/waf/stage-rules.sh <racine du paquet>
#
# Résultat dans <racine>/usr/share/w3panel/waf/ :
#   main.conf, modsecurity.conf, crs-setup.conf, plugins.conf, unicode.mapping, settings.conf
#   (modèle de /etc/nginx/modsecurity/settings.conf), VERSIONS ;
#   crs/rules/ (règles et listes de CRS), crs/plugins/ (fichiers vides de CRS et extensions
#   WordPress, Nextcloud et Drupal), crs/LICENSE et licences des extensions.
# Archives prises dans packaging/waf/sources/, refusées si leur empreinte n'est pas celle de
# packaging/waf/versions.
set -euo pipefail

readonly DEST="${1:?usage : stage-rules.sh <racine du paquet>}"
readonly WAF="$(cd "$(dirname "$0")" && pwd)"
die() { echo "stage-rules : $*" >&2; exit 1; }

# shellcheck source=versions
. "$WAF/versions"
readonly OUT="$DEST/usr/share/w3panel/waf"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# extract <archive> <empreinte> : archive vérifiée puis extraite dans $work.
extract() {
  local archive="$WAF/sources/$1"
  [[ -f $archive ]] || die "$1 absent de packaging/waf/sources"
  echo "$2  $archive" | sha256sum -c --status || die "$1 : empreinte différente de packaging/waf/versions"
  tar -xzf "$archive" -C "$work" --no-same-owner --no-same-permissions
}

extract "coreruleset-$CRS_VERSION-minimal.tar.gz" "$CRS_SHA256"
extract "wordpress-rule-exclusions-plugin-$WORDPRESS_PLUGIN_VERSION.tar.gz" "$WORDPRESS_PLUGIN_SHA256"
extract "nextcloud-rule-exclusions-plugin-$NEXTCLOUD_PLUGIN_VERSION.tar.gz" "$NEXTCLOUD_PLUGIN_SHA256"
extract "drupal-rule-exclusions-plugin-$DRUPAL_PLUGIN_VERSION.tar.gz" "$DRUPAL_PLUGIN_SHA256"

rm -rf "$OUT"
install -d -m 0755 "$OUT" "$OUT/crs" "$OUT/crs/rules" "$OUT/crs/plugins"
crs="$work/coreruleset-$CRS_VERSION"
# Règles actives (*.conf) et listes (*.data) ; pas les modèles *.conf.example.
install -m 0644 "$crs"/rules/*.conf "$crs"/rules/*.data "$OUT/crs/rules/"
install -m 0644 "$crs"/plugins/empty-*.conf "$OUT/crs/plugins/"
install -m 0644 "$crs/LICENSE" "$OUT/crs/LICENSE"
for plugin in "wordpress:$WORDPRESS_PLUGIN_VERSION" "nextcloud:$NEXTCLOUD_PLUGIN_VERSION" "drupal:$DRUPAL_PLUGIN_VERSION"; do
  name=${plugin%%:*}
  src="$work/$name-rule-exclusions-plugin-${plugin#*:}"
  install -m 0644 "$src"/plugins/*.conf "$OUT/crs/plugins/"
  install -m 0644 "$src/LICENSE" "$OUT/crs/plugins/LICENSE-$name"
done

install -m 0644 "$WAF"/conf/main.conf "$WAF"/conf/modsecurity.conf "$WAF"/conf/crs-setup.conf \
  "$WAF"/conf/plugins.conf "$WAF"/conf/settings.conf "$WAF"/conf/unicode.mapping "$OUT/"
cat >"$OUT/VERSIONS" <<EOF
CRS_VERSION=$CRS_VERSION
WORDPRESS_PLUGIN_VERSION=$WORDPRESS_PLUGIN_VERSION
NEXTCLOUD_PLUGIN_VERSION=$NEXTCLOUD_PLUGIN_VERSION
DRUPAL_PLUGIN_VERSION=$DRUPAL_PLUGIN_VERSION
EOF
chmod 0644 "$OUT/VERSIONS"
