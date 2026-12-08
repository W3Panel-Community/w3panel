// Package resources : modèles de resources/ intégrés aux programmes à la compilation, quand le
// panneau et w3panel-root doivent en avoir exactement la même version. Ce fichier n'est pas
// livré dans /usr/share/w3panel/resources (retiré par packaging/build-deb.sh).
package resources

import _ "embed"

// PHPPool : modèle du pool PHP-FPM d'un site (etc/php/pool.conf), en-tête compris.
//
//go:embed etc/php/pool.conf
var PHPPool string

// RedirectVhost, RedirectVhostHTTP3 : bloc de redirection d'un vhost (nginx/vhost_template),
// repris au rendu pour les domaines associés redirigés vers le domaine principal (G-345) ; le
// fichier livré reste celui que lit la création d'un site.
//
//go:embed nginx/vhost_template/redirect
var RedirectVhost string

//go:embed nginx/vhost_template/redirect-http3
var RedirectVhostHTTP3 string
