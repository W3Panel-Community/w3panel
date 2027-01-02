#!/bin/bash
# Construit build/deb/w3panel_<version>_<arch>.deb, sans root (dpkg-deb --root-owner-group).
# Fichier nommé d'après l'application (W3Panel, G-391) ; le paquet Debian reste « w3panel ».
# Usage (depuis W3Panel/) : packaging/build-deb.sh [--arch amd64|arm64]
# Sans --arch : architecture de Go sur la machine. Binaires statiques (CGO_ENABLED=0) :
# compilation croisée directe, aucune dépendance à la glibc de la cible. Rien d'autre n'est
# compilé : le module ModSecurity de nginx vient de la distribution (G-135).
set -euo pipefail

cd "$(dirname "$0")/.."
readonly ROOT="$PWD"
readonly PKG="$ROOT/packaging"
version=$(tr -d ' \n' < "$PKG/VERSION")
arch=$(go env GOARCH)
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) arch="${2:?--arch demande amd64 ou arm64}"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
case "$arch" in
  amd64 | arm64) ;;
  *) echo "architecture non prise en charge : $arch (amd64 ou arm64)" >&2; exit 2 ;;
esac
readonly OUT="$ROOT/build/deb"
readonly DEB="$OUT/w3panel_${version}_${arch}.deb"
readonly STAGE="$OUT/w3panel_${version}_${arch}"

rm -rf "$STAGE"
install -d "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/usr/lib/w3panel/libexec" \
  "$STAGE/usr/share/w3panel" "$STAGE/usr/share/doc/w3panel" "$STAGE/lib/systemd/system" \
  "$STAGE/etc/w3panel" "$STAGE/etc/sudoers.d" "$STAGE/etc/cron.d"

# Front (gabarits, CSS, JS) compilé par Vite avant Go, qui l'intègre au binaire (G-038).
# Node.js n'est nécessaire que sur la machine de compilation.
command -v npm >/dev/null || { echo "npm introuvable : Node.js ^20.19 ou >= 22.12 est nécessaire pour compiler le front (web/)" >&2; exit 1; }
(cd "$ROOT/web" && npm ci --ignore-scripts --no-audit --no-fund >/dev/null && npm run build >/dev/null)

for cmd in w3panel w3paneld w3panel-api; do
  GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=$version" -o "$STAGE/usr/bin/$cmd" "./cmd/$cmd"
done
chmod 0755 "$STAGE/usr/bin/w3panel" "$STAGE/usr/bin/w3paneld" "$STAGE/usr/bin/w3panel-api"
# Changement de propriétaire sans suivre les liens, seul moyen en root (audit AE-6).
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
  -o "$STAGE/usr/lib/w3panel/libexec/w3panel-chown-tree" ./cmd/w3panel-chown-tree
chmod 0755 "$STAGE/usr/lib/w3panel/libexec/w3panel-chown-tree"
# Opérations root validées du côté root (comptes des sites ; audit AE-7) : remplace useradd,
# usermod, userdel, groupdel, chpasswd, pkill et crontab dans le sudoers.
# Version de W3Panel posée aussi ici : min_w3panel_version des modules externes (lot O2).
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$version" \
  -o "$STAGE/usr/lib/w3panel/libexec/w3panel-root" ./cmd/w3panel-root
chmod 0755 "$STAGE/usr/lib/w3panel/libexec/w3panel-root"
# Extraction et mise en place des fichiers restaurés, sous l'identité du site seulement (G-067).
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
  -o "$STAGE/usr/lib/w3panel/libexec/w3panel-restore-files" ./cmd/w3panel-restore-files
# Lecture des journaux pour la page Logs, en root ou sous le compte d'un site.
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
  -o "$STAGE/usr/lib/w3panel/libexec/w3panel-logread" ./cmd/w3panel-logread
chmod 0755 "$STAGE/usr/lib/w3panel/libexec/w3panel-logread"
# Serveur ACME-DNS (G-191), lancé par w3panel-acmedns.service sous son propre compte.
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
  -o "$STAGE/usr/lib/w3panel/libexec/w3panel-acmedns" ./cmd/w3panel-acmedns
chmod 0755 "$STAGE/usr/lib/w3panel/libexec/w3panel-restore-files"

# CLI : /usr/bin/wpanelctl → sudo → /usr/bin/wpanelctlWrapper → runuser wpanel → /usr/lib/w3panel/wpanelctl
# (lien vers w3panel : le binaire passe en mode CLI sous ce nom).
install -m 0755 "$PKG/bin/wpanelctl" "$PKG/bin/wpanelctlWrapper" "$STAGE/usr/bin/"
ln -s ../../bin/w3panel "$STAGE/usr/lib/w3panel/wpanelctl"
# Ancien nom de la commande (avant 0.40.0), gardé pour les scripts et les tâches cron des
# administrateurs jusqu'à la fin de la compatibilité (D8) : même chaîne sudo que wpanelctl.
ln -s wpanelctl "$STAGE/usr/bin/lpanelctl"
# Mise à jour (G-503) : commande du paquet, qui vérifie la signature d'une version avec les clés
# posées ici avant de lancer quoi que ce soit de téléchargé.
install -D -m 0755 "$PKG/bin/w3panel-update" "$STAGE/usr/sbin/w3panel-update"
install -d "$STAGE/usr/share/w3panel/keys"
if compgen -G "$PKG/keys/*.pub" >/dev/null; then
  install -m 0644 "$PKG"/keys/*.pub "$STAGE/usr/share/w3panel/keys/"
else
  echo "build-deb : aucune clé dans packaging/keys/, paquet d'essai non publiable (signing-key.sh)" >&2
fi
install -m 0755 "$PKG/w3panel-setup" "$STAGE/usr/lib/w3panel/w3panel-setup"
# Reconstruction des sites après la perte du serveur (LP-AUDIT-181), lancée en root à la main.
install -m 0755 "$PKG/w3panel-rebuild" "$STAGE/usr/lib/w3panel/w3panel-rebuild"
install -m 0755 "$PKG/libexec/w3panel-db-export" "$PKG/libexec/w3panel-db-import" "$PKG/libexec/w3panel-pg-export" "$PKG/libexec/w3panel-pg-import" \
  "$PKG/libexec/w3panel-rclone" "$PKG/libexec/w3panel-journal" "$PKG/libexec/w3panel-zfs" "$PKG/libexec/w3panel-php" "$PKG/libexec/w3panel-postgresql" \
  "$PKG/libexec/w3panel-nginx-modules" "$PKG/libexec/w3panel-clamav" "$PKG/libexec/w3panel-php-fpm" "$STAGE/usr/lib/w3panel/libexec/"

# Pare-feu applicatif (G-135) : plus de module compilé dans le paquet, le module de nginx et la
# bibliothèque viennent de la distribution. Crochet d'apt : règles recontrôlées après chaque
# passage de dpkg (mise à jour du moteur par la distribution).
install -d "$STAGE/etc/apt/apt.conf.d"
install -m 0644 "$PKG/apt/w3panel-nginx-modules" "$STAGE/etc/apt/apt.conf.d/90w3panel-nginx-modules"
install -m 0644 "$PKG/apt/w3panel-update-stamp" "$STAGE/etc/apt/apt.conf.d/15w3panel-update-stamp"
install -m 0644 "$PKG/apt/w3panel-php-fpm" "$STAGE/etc/apt/apt.conf.d/91w3panel-php-fpm"
# Règles du pare-feu applicatif (lot W1) : CRS et extensions d'exclusion figés (archives et
# empreintes dans packaging/waf), configuration de base, dans /usr/share/w3panel/waf.
"$PKG/waf/stage-rules.sh" "$STAGE"

# Adminer (version figée, empreinte contrôlée par TestAdminerPinned) et son extension.
install -d "$STAGE/usr/share/w3panel/adminer"
install -m 0644 "$PKG/adminer/adminer.php" "$PKG/adminer/index.php" "$PKG/adminer/LICENSE" "$STAGE/usr/share/w3panel/adminer/"
install -m 0644 "$PKG/adminer/php-fpm.conf" "$STAGE/etc/w3panel/adminer-fpm.conf"
install -m 0644 "$PKG/adminer/sqlite-fpm.conf" "$STAGE/etc/w3panel/adminer-sqlite-fpm.conf"

# Configuration des services des sites, posée par w3panel-install (nginx de la
# distribution, ProFTPD ; décisions G-039 et G-134).
install -d "$STAGE/usr/share/w3panel/system"
# Shell interactif des comptes de site et SSH (chargé par leur ~/.bashrc) : nvm, locale.
install -D -m 0644 "$PKG/bashrc/bashrc" "$STAGE/etc/bashrc/bashrc"
# Module Console (G-351) : démarrage de bash dans la console d'un site (bash --rcfile).
install -D -m 0644 "$PKG/console/bashrc" "$STAGE/usr/share/w3panel/console/bashrc"
# Page des visiteurs d'un site suspendu (G-412), servie par nginx (alias du bloc 503).
install -D -m 0644 "$PKG/suspended/index.html" "$STAGE/usr/share/w3panel/suspended/index.html"
install -m 0644 "$PKG/system/nginx-w3panel.conf" "$PKG/system/proftpd-w3panel.conf" "$STAGE/usr/share/w3panel/system/"

# Réglages du noyau (SEC-08) : liens physiques et symboliques protégés, appliqués par
# w3panel-setup ; fichier du paquet sous /usr/lib (un fichier de /etc du même nom l'emporte).
install -D -m 0644 "$PKG/sysctl/60-w3panel.conf" "$STAGE/usr/lib/sysctl.d/60-w3panel.conf"

# Ressources (squelettes, contrôleurs du cache de pages, blocs nginx, modèles de vhost).
cp -a "$ROOT/resources" "$STAGE/usr/share/w3panel/resources"
# resources.go intègre des modèles aux programmes (pool PHP-FPM) : pas une ressource à livrer.
rm -f "$STAGE/usr/share/w3panel/resources/"*.go
chmod -R u+rwX,go+rX,go-w "$STAGE/usr/share/w3panel/resources"

install -m 0644 "$PKG/systemd/w3panel.service" "$PKG/systemd/w3paneld.service" "$PKG/systemd/w3panel-adminer.service" "$PKG/systemd/w3panel-adminer-sqlite@.service" "$PKG/systemd/w3panel-api.service" "$PKG/systemd/w3panel-redis@.service" "$PKG/systemd/w3panel-acmedns.service" "$PKG/systemd/w3panel-app@.socket" "$PKG/systemd/w3panel-app@.service" "$PKG/systemd/w3panel-app-port@.socket" "$PKG/systemd/w3panel-app-port@.service" "$PKG/systemd/w3panel-php-fpm@.service" "$PKG/systemd/w3panel-clamd.service" "$PKG/systemd/w3panel-clamav-relay.service" "$STAGE/lib/systemd/system/"
# Surcharge de proftpd.service (G-399) : dossier de la table des bannissements, relance après
# un plantage au rechargement.
install -d -m 0755 "$STAGE/lib/systemd/system/proftpd.service.d"
install -m 0644 "$PKG/systemd/proftpd-w3panel.conf" "$STAGE/lib/systemd/system/proftpd.service.d/w3panel.conf"
install -m 0640 "$PKG/config.toml" "$STAGE/etc/w3panel/config.toml"
install -m 0440 "$PKG/sudoers/w3panel" "$STAGE/etc/sudoers.d/w3panel"
# Copie de référence (LP-AUDIT-182) : remise par w3panel-setup si le fichier de /etc manque
# ou si visudo le refuse (fichier de configuration du paquet : dpkg ne le remet pas s'il a été
# supprimé).
install -d -m 0755 "$STAGE/usr/share/w3panel/sudoers"
install -m 0440 "$PKG/sudoers/w3panel" "$STAGE/usr/share/w3panel/sudoers/w3panel"
# Tâches planifiées (G-267, LP-AUDIT-150) : modèle livré hors de /etc, posé dans
# /etc/cron.d/w3panel par w3panel-setup à chaque mise à jour (plus un fichier de
# configuration du paquet : modifié sur le serveur, dpkg gardait l'ancien sans les tâches
# ajoutées depuis).
install -d -m 0755 "$STAGE/usr/share/w3panel/cron"
install -m 0644 "$PKG/cron/w3panel" "$STAGE/usr/share/w3panel/cron/w3panel"
install -d "$STAGE/etc/logrotate.d"
install -m 0644 "$PKG/logrotate/w3panel" "$STAGE/etc/logrotate.d/w3panel"
install -m 0644 "$ROOT/README.md" "$ROOT/docs/fr/installation/doc_installation.md" "$ROOT/docs/fr/api/doc_api-rest.md" "$STAGE/usr/share/doc/w3panel/"
# Licence de W3Panel (GPL-3.0-only), au format de Debian ; texte complet dans
# /usr/share/common-licenses/GPL-3 (paquet base-files).
install -m 0644 "$PKG/debian/copyright" "$STAGE/usr/share/doc/w3panel/copyright"
# Avis de licence des bibliothèques du terminal de la console (MIT, G-354), compilées dans le front.
install -D -m 0644 "$ROOT/web/node_modules/@xterm/xterm/LICENSE" "$STAGE/usr/share/doc/w3panel/licenses/xterm.LICENSE"
install -D -m 0644 "$ROOT/web/node_modules/@xterm/addon-fit/LICENSE" "$STAGE/usr/share/doc/w3panel/licenses/xterm-addon-fit.LICENSE"

sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" "$PKG/debian/control" > "$STAGE/DEBIAN/control"
install -m 0644 "$PKG/debian/conffiles" "$STAGE/DEBIAN/conffiles"
install -m 0755 "$PKG/debian/preinst" "$PKG/debian/postinst" "$PKG/debian/prerm" "$PKG/debian/postrm" "$STAGE/DEBIAN/"

dpkg-deb --root-owner-group --build "$STAGE" "$DEB" >/dev/null
# Script d'installation sur machine neuve, livré à côté du paquet (il s'exécute avant lui).
install -m 0755 "$PKG/w3panel-install" "$OUT/w3panel-install"
echo "$DEB"
echo "$OUT/w3panel-install"
