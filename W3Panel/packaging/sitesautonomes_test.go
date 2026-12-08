package packaging

import (
	"strings"
	"testing"
)

// todo_sites-autonomes.md, règle du §2 : ce qu'un site utilise pour répondre n'est arrêté par
// aucun script du paquet, et la mise à jour pose les unités propres aux sites.
func TestSitesSurvivePackageRemoval(t *testing.T) {
	for _, script := range []string{"debian/prerm", "debian/postrm", "debian/preinst"} {
		body := read(t, script)
		for _, unit := range []string{"w3panel-php-fpm@", "w3panel-redis@", "w3panel-app@"} {
			if strings.Contains(body, unit) {
				t.Errorf("%s touche aux services des sites (%s)", script, unit)
			}
		}
		for _, dir := range []string{"/etc/w3panel/php-fpm", "/etc/w3panel/redis", "/etc/systemd/system/w3panel-"} {
			if strings.Contains(body, dir) {
				t.Errorf("%s touche aux fichiers des sites (%s)", script, dir)
			}
		}
	}
	setup := read(t, "w3panel-setup")
	pools, app, redis := strings.Index(setup, "wpanelctl php:pools:sync"), strings.Index(setup, "wpanelctl site:app:socket:sync"), strings.Index(setup, "wpanelctl site:redis:sync")
	if pools < 0 || app < 0 || redis < 0 {
		t.Fatalf("w3panel-setup : synchronisations des unités des sites absentes (%d %d %d)", pools, app, redis)
	}
	// Les modèles restent livrés pendant la transition (décision D4) : un serveur coupé entre le
	// dépaquetage et w3panel-setup redémarre ses sites sur eux.
	build := read(t, "build-deb.sh")
	for _, f := range []string{"w3panel-php-fpm@.service", "w3panel-redis@.service", "w3panel-app@.socket", "w3panel-app@.service"} {
		if !strings.Contains(build, `"$PKG/systemd/`+f+`"`) {
			t.Errorf("modèle %s plus livré : la transition n'est pas finie", f)
		}
	}
}
