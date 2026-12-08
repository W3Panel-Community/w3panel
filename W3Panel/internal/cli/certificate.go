package cli

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"
	"w3panel/internal/acmedns"

	"w3panel/internal/certs"
	"w3panel/internal/site"
	"w3panel/internal/taskstate"
)

// certificateCommands déclare les commandes des certificats (Let's Encrypt, import, renouvellement).
func certificateCommands() []*Command {
	return []*Command{
		{Name: "lets-encrypt:install:certificate", Description: "wpanelctl lets-encrypt:install:certificate --domainName=www.domain.com --subjectAlternativeName=domain1.com,www.domain1.com", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}, {Name: "subjectAlternativeName"}}, Run: letsEncryptInstall},
		{Name: "lets-encrypt:renew:certificates", Description: "wpanelctl lets-encrypt:renew:certificates [--delay=true]", Profiles: wpanel, Options: []Option{{Name: "delay"}}, Run: letsEncryptRenew},
		// G-088 : domaine personnalisé du panneau avec un certificat Let's Encrypt (installation
		// par w3panel-install --domain, ou relance à la main).
		{Name: "lets-encrypt:install:custom-domain:certificate", Description: "wpanelctl lets-encrypt:install:custom-domain:certificate --domainName=panel.domain.com", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}}, Run: letsEncryptInstallCustomDomain},
		{Name: "site:install:certificate", Description: "wpanelctl site:install:certificate --domainName=www.domain.com --privateKey=/path/to/private.key --certificate=/path/to/certificate.crt --certificateChain=/path/to/chain.crt", Profiles: root,
			Options: []Option{{Name: "domainName", Required: true}, {Name: "privateKey", Required: true}, {Name: "certificate", Required: true}, {Name: "certificateChain"}}, Run: siteInstallCertificate},
	}
}

// certManager renvoie le gestionnaire de certificats de la CLI.
func (e *Env) certManager() (*certs.Manager, error) {
	if e.Certs == nil {
		return nil, errors.New("Certificates are not available.")
	}
	return e.Certs, nil
}

// letsEncryptInstall : LetsEncryptInstallCertificateCommand (domaines par défaut du site
// puis --subjectAlternativeName ; essai à blanc puis production).
func letsEncryptInstall(ctx context.Context, e *Env, in *Input) int {
	m, err := e.certManager()
	if err != nil {
		return e.Error(err.Error())
	}
	domain := strings.TrimSpace(in.Opt("domainName"))
	s, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return e.Error(err.Error())
	}
	if s == nil {
		return e.Error(fmt.Sprintf("DomainName \"%s\" does not exist.", domain))
	}
	// Noms du site, domaines associés compris (G-346), sans les jokers (HTTP-01).
	domains, err := certs.SiteDomains(ctx, e.DB, s, true)
	if err != nil {
		return e.Error(err.Error())
	}
	domains = append(domains, strings.Split(in.Opt("subjectAlternativeName"), ",")...)
	clean, err := certs.CleanDomains(domains)
	if err != nil {
		return e.Error(err.Error())
	}
	if _, err := m.IssueLetsEncrypt(ctx, s, clean); err != nil {
		return e.Error(err.Error()) // ValidationError : « domaine: message, … » comme le PHP
	}
	e.Println("<info>Certificate installation was successful.</info>")
	return 0
}

// letsEncryptRenew : LetsEncryptRenewCertificatesCommand (cron 05:15). L'échec d'un site
// devient une notification et le code reste 0 comme dans le PHP ; une erreur de la base ou
// de la notification donne le code 1.
func letsEncryptRenew(ctx context.Context, e *Env, in *Input) int {
	m, err := e.certManager()
	if err != nil {
		return e.Error(err.Error())
	}
	// --delay (cron) : attente tirée au hasard, de 0 à 60 min, pour ne pas joindre Let's Encrypt à
	// la même minute depuis toutes les installations (G-284, LP-AUDIT-174).
	if d := in.Opt("delay"); d != "" && d != "0" {
		sleep := e.Sleep
		if sleep == nil {
			sleep = time.Sleep
		}
		sleep(time.Duration(rand.IntN(3601)) * time.Second)
	}
	res, err := m.RenewAll(ctx)
	// Serveur ACME-DNS (G-191) : comptes des sites supprimés retirés ; serveur arrêté : rien.
	if e.ACMEDNS != nil {
		if st, lerr := acmedns.LoadSettings(ctx, e.DB); lerr == nil && st.Enabled {
			// Comptes jamais confirmés depuis 30 jours retirés aussi (G-206, AG-08).
			if _, ferr := e.ACMEDNS.ForgetUnconfirmed(ctx, 0); ferr != nil {
				e.Println("<comment>Unconfirmed ACME-DNS accounts not removed: " + ferr.Error() + "</comment>")
			}
			if _, perr := e.ACMEDNS.Prune(ctx); perr != nil {
				e.Println("<comment>ACME-DNS accounts of deleted sites not removed: " + perr.Error() + "</comment>") // AG-30
			}
		}
	}
	// Domaine personnalisé du panneau : certificat Let's Encrypt renouvelé à 30 jours ou moins
	// (G-088, échec notifié) ; certificat importé : expiration notifiée (G-079 ; jamais
	// renouvelé par W3Panel).
	if e.CustomDomain != nil {
		if renewed, rerr := e.CustomDomain.Renew(ctx); rerr != nil {
			err = errors.Join(err, rerr)
		} else if renewed {
			e.Println("<info>Certificate renewing for the W3Panel custom domain was successful.</info>")
		}
		if days, cerr := e.CustomDomain.CheckExpiry(ctx); cerr != nil {
			err = errors.Join(err, cerr)
		} else if days >= 0 {
			e.Println(fmt.Sprintf("<comment>The certificate of the W3Panel custom domain expires in %d days: import a new one.</comment>", days))
		}
	}
	// Certificats importés des sites : échéance notifiée (G-208, AG-27 ; jamais renouvelés par
	// W3Panel).
	if expiring, cerr := m.CheckImportedExpiry(ctx); cerr != nil {
		err = errors.Join(err, cerr)
	} else {
		for _, x := range expiring {
			e.Println(fmt.Sprintf("<comment>The imported certificate of the site \"%s\" expires in %d days: import a new one.</comment>", x.Domain, x.Days))
		}
	}
	for _, r := range res {
		switch {
		case r.Pending:
			e.Println(fmt.Sprintf("<comment>Certificate of the domain \"%s\" needs a DNS validation: TXT records to publish (see its SSL/TLS page).</comment>", r.Domain))
		case r.Err == nil:
			e.Println(fmt.Sprintf("<info>Certificate renewing for the domain \"%s\" was successful.</info>", r.Domain))
		}
	}
	if err != nil {
		return e.Error(err.Error())
	}
	_ = taskstate.Succeeded(ctx, e.DB, taskstate.Certificates, e.Now()) // fraîcheur (G-267)
	return 0
}

// readCertFile : CheckIfFileExistsCommand + CatFileCommand. Le fichier est lu sous
// l'identité de wpanelctl (wpanel) et non plus par un cat en root : il doit être lisible par wpanel.
func readCertFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("File \"%s\" does not exist.", path)
	}
	if err != nil {
		return "", fmt.Errorf("File \"%s\" is not readable.", path)
	}
	return strings.TrimSpace(string(b)), nil
}

// siteInstallCertificate : SiteInstallCertificateCommand (retire de l'historique les
// certificats non auto-signés, installe et active le certificat importé).
func siteInstallCertificate(ctx context.Context, e *Env, in *Input) int {
	m, err := e.certManager()
	if err != nil {
		return e.Error(err.Error())
	}
	domain := strings.TrimSpace(in.Opt("domainName"))
	s, err := site.Repo{DB: e.DB}.ByName(ctx, domain)
	if err != nil {
		return e.Error(err.Error())
	}
	if s == nil {
		return e.Error(fmt.Sprintf("Site \"%s\" does not exist.", domain))
	}
	var c certs.Cert
	for _, f := range []struct {
		opt string
		dst *string
	}{{"privateKey", &c.KeyPEM}, {"certificate", &c.CertPEM}, {"certificateChain", &c.ChainPEM}} {
		p := strings.TrimSpace(in.Opt(f.opt))
		if p == "" {
			continue
		}
		v, err := readCertFile(p)
		if err != nil {
			return e.Error(err.Error())
		}
		*f.dst = v
	}
	if v := certs.Validate(c); len(v) > 0 {
		for _, field := range []string{certs.FieldPrivateKey, certs.FieldCertificate, certs.FieldChain} {
			for _, msg := range v[field] {
				e.Println(fmt.Sprintf("<error>%s: %s</error>", field, msg))
			}
		}
		return 1
	}
	if _, err := m.Import(ctx, s, c, true); err != nil {
		return e.Error(err.Error())
	}
	e.Println("<info>Certificate has been installed.</info>")
	return 0
}

// letsEncryptInstallCustomDomain : domaine personnalisé du panneau avec un certificat
// Let's Encrypt (G-088). Code 0 : certificat émis, installé et servi par le panneau sur
// https://<domaine>:<port> ; 1 : échec (message explicite, rien n'est laissé à moitié :
// vhost précédent remis, accès par l'adresse IP inchangé), ou certificat installé mais pas
// encore servi (ErrNotServedYet).
func letsEncryptInstallCustomDomain(ctx context.Context, e *Env, in *Input) int {
	if e.CustomDomain == nil {
		return e.Error("The custom domain requires the panel to serve HTTPS itself.")
	}
	domain, msgs, err := e.CustomDomain.Validate(ctx, in.Opt("domainName"))
	if err != nil {
		return e.Error(err.Error())
	}
	if len(msgs) > 0 {
		return e.Error(fmt.Sprintf("Domain name \"%s\": %s", domain, strings.Join(msgs, " ")))
	}
	if err := e.CustomDomain.EnableLetsEncrypt(ctx, domain); err != nil {
		return e.Error(err.Error())
	}
	e.Println(fmt.Sprintf("<info>W3Panel is served on https://%s:%d with a Let's Encrypt certificate.</info>", domain, e.CustomDomain.Port()))
	return 0
}
