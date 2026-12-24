// Package systemdunits : modèles des unités des sites, intégrés à w3panel-root à la
// compilation (todo_sites-autonomes.md, lot S1).
//
// Ces fichiers sont aussi livrés tels quels dans /lib/systemd/system par packaging/build-deb.sh,
// le temps de la migration des serveurs existants (décision D4). w3panel-root en tire l'unité
// propre à chaque site, écrite dans /etc/systemd/system : systemd la préfère au modèle du même
// nom, et dpkg ne la retire jamais. Un site continue donc de tourner une fois W3Panel retiré.
// Ce fichier Go n'est pas livré (build-deb.sh copie les unités une par une).
package systemdunits

import _ "embed"

// PHPFPM : PHP-FPM d'un site (w3panel-php-fpm@<version>-<domaine>.service, G-268).
//
//go:embed w3panel-php-fpm@.service
var PHPFPM string

// Redis : Redis d'un site (w3panel-redis@<compte>.service, G-083).
//
//go:embed w3panel-redis@.service
var Redis string

// AppSocket, AppService : porte et relais de l'application d'un site en mode socket
// (w3panel-app@<compte>.socket et .service, G-217). Le mode port garde son relais propre à
// W3Panel (G-266, décision D3) : pas d'unité par site.
//
//go:embed w3panel-app@.socket
var AppSocket string

//go:embed w3panel-app@.service
var AppService string

// ExtModuleSocket, ExtModuleService : modèles figés du socket et du service d'un module externe
// officiel (todo_modules-officiels.md, lot O2), d'où w3panel-root tire
// w3panel-mod-<id>.socket et .service. Non livrés dans /lib/systemd/system.
//
//go:embed w3panel-mod.socket.in
var ExtModuleSocket string

//go:embed w3panel-mod.service.in
var ExtModuleService string
