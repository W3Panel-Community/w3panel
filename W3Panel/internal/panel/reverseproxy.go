package panel

import (
	"net/http"

	"w3panel/internal/site"
	"w3panel/internal/web"
)

// Pages d'un reverse proxy (G-478, demande de l'utilisateur du 1er janv. 2027) : il n'a ni fichiers
// ni application à lui. Ses onglets SSH / FTP, File Manager, Databases et Cron Jobs sont cachés.
// Rien n'est bloqué : les pages, l'API et wpanelctl répondent toujours, et un onglet reste affiché
// tant qu'il sert, pour que rien ne soit oublié derrière un onglet absent.

// hiddenSiteTabs : hiddenSiteTabs(domaine, type) des gabarits, clés des onglets cachés d'un site.
// Lu seulement quand le gabarit d'un site le demande. Base illisible : rien n'est caché.
func (p *Panel) hiddenSiteTabs(r *http.Request) func(domain, typ string) []string {
	return func(domain, typ string) []string {
		out := []string{}
		if typ != site.TypeReverseProxy {
			return out
		}
		// Bases : aussi les utilisateurs SQL gardés (G-465) et les fichiers SQLite liés. Connexion :
		// une clé, un mot de passe ou un compte, et non l'accès seul, ouvert par défaut.
		var databases, crons, logins bool
		err := p.DB.QueryRowContext(r.Context(), `SELECT
			EXISTS (SELECT 1 FROM "database" WHERE site_id = s.id) OR EXISTS (SELECT 1 FROM w3panel_database_free_user WHERE site_id = s.id)
				OR EXISTS (SELECT 1 FROM w3panel_site_sqlite WHERE site_id = s.id),
			EXISTS (SELECT 1 FROM cron_job WHERE site_id = s.id),
			EXISTS (SELECT 1 FROM w3panel_site_login WHERE site_id = s.id AND (TRIM(ssh_keys) <> '' OR password_set OR ftp_password_hash <> ''))
				OR EXISTS (SELECT 1 FROM w3panel_ftp_account WHERE site_id = s.id) OR EXISTS (SELECT 1 FROM ssh_user WHERE site_id = s.id)
				OR EXISTS (SELECT 1 FROM ftp_user WHERE site_id = s.id) OR EXISTS (SELECT 1 FROM w3panel_sftp_user WHERE site_id = s.id)
			FROM site s WHERE s.domain_name = ?`, domain).Scan(&databases, &crons, &logins)
		if err != nil {
			web.LoggerFrom(r.Context()).Error("onglets d'un reverse proxy", "erreur", err)
			return out
		}
		out = append(out, "file-manager")
		for _, t := range []struct {
			key  string
			used bool
		}{{"databases", databases}, {"cron-jobs", crons}, {"users", logins}} {
			if !t.used {
				out = append(out, t.key)
			}
		}
		return out
	}
}
