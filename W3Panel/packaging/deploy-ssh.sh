#!/bin/bash
# Installe (ou met à jour) W3Panel sur un serveur distant par SSH.
# Usage (depuis W3Panel/) : packaging/deploy-ssh.sh utilisateur@serveur [options]
#   --php "8.3 8.4"      versions de PHP-FPM passées à w3panel-install
#   --with-postgresql    passé à w3panel-install
#   --build              reconstruit le paquet même s'il existe déjà
#   --update             mise à jour seule : apt install --reinstall du paquet (même version
#                        acceptée), sans w3panel-install ; configuration modifiée gardée
#   --port N             port SSH (défaut : 22)
#   -i fichier           clé SSH à utiliser
#
# Le compte SSH peut être root ou un compte avec sudo (debian, ubuntu…).
# L'architecture du serveur est lue par SSH ; le paquet correspondant est construit
# s'il manque (packaging/build-deb.sh). Les fichiers sont copiés dans ~/w3panel-deploy
# sur le serveur, leurs empreintes vérifiées, puis l'installation est lancée.
set -euo pipefail

cd "$(dirname "$0")/.."
readonly OUT="$PWD/build/deb"
version=$(tr -d ' \n' < packaging/VERSION)

die() { echo "deploy-ssh : $*" >&2; exit 1; }
usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; }

target="" php="" with_postgresql="" force_build="" update="" port=22 identity=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --php) php="${2:?--php demande une liste de versions}"; shift 2 ;;
    --with-postgresql) with_postgresql=1; shift ;;
    --build) force_build=1; shift ;;
    --update) update=1; shift ;;
    --port) port="${2:?--port demande un numéro}"; shift 2 ;;
    -i) identity=(-i "${2:?-i demande un fichier de clé}"); shift 2 ;;
    -h | --help) usage; exit 0 ;;
    -*) die "option inconnue : $1 (voir --help)" ;;
    *) [[ -z $target ]] || die "un seul serveur à la fois"; target="$1"; shift ;;
  esac
done
[[ -n $target ]] || { usage; exit 2; }
[[ $port =~ ^[0-9]+$ ]] || die "port invalide : $port"
if [[ -n $php && ! $php =~ ^[0-9.\ ]+$ ]]; then
  die "versions de PHP invalides : $php (exemple : \"8.3 8.4\")"
fi

# Une seule connexion SSH partagée : le mot de passe ou la phrase de la clé
# n'est demandé qu'une fois.
ctl_dir=$(mktemp -d)
trap 'ssh -o ControlPath="$ctl_dir/s" -O exit "$target" 2>/dev/null || true; rm -rf "$ctl_dir"' EXIT
ssh_opts=(-p "$port" "${identity[@]}" -o ControlMaster=auto -o ControlPath="$ctl_dir/s" -o ControlPersist=120)
scp_opts=(-P "$port" "${identity[@]}" -o ControlPath="$ctl_dir/s")

echo "==> Connexion à $target"
remote_info=$(ssh "${ssh_opts[@]}" "$target" \
  'echo "$(id -u) $(dpkg --print-architecture) $(. /etc/os-release && echo "$ID $VERSION_ID")"') \
  || die "connexion SSH impossible"
read -r remote_uid arch os_id os_version <<< "$remote_info"
echo "    système : $os_id $os_version, architecture : $arch, uid : $remote_uid"
case "$arch" in amd64 | arm64) ;; *) die "architecture non prise en charge : $arch" ;; esac

sudo=""
if [[ $remote_uid != 0 ]]; then
  sudo="sudo"
  echo "    compte non root : les commandes d'installation passent par sudo"
fi

deb="w3panel_${version}_${arch}.deb"
if [[ -n $force_build || ! -f $OUT/$deb || ! -f $OUT/w3panel-install ]]; then
  echo "==> Construction de $deb"
  packaging/build-deb.sh --arch "$arch"
fi
[[ -f $OUT/$deb ]] || die "paquet introuvable : $OUT/$deb"

echo "==> Empreintes"
(cd "$OUT" && sha256sum "$deb" w3panel-install > "SHA256SUMS.deploy")

echo "==> Copie vers $target:~/w3panel-deploy/"
ssh "${ssh_opts[@]}" "$target" 'mkdir -p ~/w3panel-deploy'
scp "${scp_opts[@]}" "$OUT/$deb" "$OUT/w3panel-install" "$target:w3panel-deploy/"
scp "${scp_opts[@]}" "$OUT/SHA256SUMS.deploy" "$target:w3panel-deploy/SHA256SUMS"

if [[ -n $update ]]; then
  # Sans terminal, dpkg ne peut pas demander quoi faire d'un fichier de configuration
  # modifié sur le serveur (adminer-fpm.conf, config.toml…) et s'arrête, paquet à moitié
  # installé. On garde la version du serveur, comme les mises à jour automatiques ; celle du
  # paquet est posée à côté (.dpkg-dist).
  install_cmd="$sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall --no-install-recommends -o DPkg::Lock::Timeout=1800"
  install_cmd+=" -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold ./$deb"
else
  install_cmd="$sudo ./w3panel-install --package ./$deb"
  [[ -n $php ]] && install_cmd+=" --php '$php'"
  [[ -n $with_postgresql ]] && install_cmd+=" --with-postgresql"
fi

# Adresse utilisée pour joindre le serveur : c'est elle que le lien de création de
# l'administrateur doit viser (le serveur peut ne voir que son adresse privée).
host="${target#*@}"
links_cmd="$sudo /usr/lib/w3panel/w3panel-setup --setup-links"
[[ ! $host =~ ^[A-Za-z0-9.:-]+$ ]] || links_cmd+=" '$host'"

echo "==> Installation sur le serveur : $install_cmd"
# -t : terminal interactif, pour le mot de passe sudo et les questions de dpkg. Les liens
# de création de l'administrateur (jeton compris, G-048) sont réaffichés en dernier ; rien
# n'est affiché si l'administrateur existe déjà.
ssh -t "${ssh_opts[@]}" "$target" "set -e
cd ~/w3panel-deploy
sha256sum -c SHA256SUMS
chmod +x w3panel-install
$install_cmd
echo
$links_cmd"

echo
echo "==> Terminé. Panneau : https://$host:8443/"
echo "    Lien de création de l'administrateur, tant qu'il n'existe pas :"
echo "    ssh -t $target $links_cmd"
echo "    Journaux : ssh -t $target sudo journalctl -u w3panel -n 100"
