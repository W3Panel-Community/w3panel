package sitestaging

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/sitedomain"
	"w3panel/internal/system"
)

// WordPress garde son adresse en base : elle est remplacée par celle du Staging, dans tout ce qui
// la cite. Les commandes tournent sous le compte du Staging, sans charger extensions ni thème.

// webRoot : racine web d'un site.
func webRoot(st *site.Site) string { return path.Join("/home", st.User, "htdocs", st.RootDirectory) }

// readable : fichier lisible par le compte user.
func (s *Service) readable(ctx context.Context, file, user string) (bool, error) {
	c, err := system.Readable(file, user)
	c.OKCodes = []int{0, 1}
	if err != nil {
		return false, err
	}
	res, err := s.Run.Run(ctx, c)
	return err == nil && res.Code == 0, err
}

// isWordPress : la racine web de la production est celle d'un WordPress configuré.
func (s *Service) isWordPress(ctx context.Context, src *source) (bool, error) {
	if src.Type != site.TypePHP {
		return false, nil
	}
	for _, f := range []string{"wp-config.php", "wp-includes/version.php"} {
		if ok, err := s.readable(ctx, webRoot(src.Site)+"/"+f, src.User); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// wpGet lit une valeur du wp-config.php d'un site, sous son compte (vide : non définie).
func (s *Service) wpGet(ctx context.Context, st *site.Site, name, kind string) (string, error) {
	res, err := s.Run.Run(ctx, system.Cmd{Name: "wp config get " + name, Program: system.ProgWp, As: st.User, Timeout: time.Minute, OKCodes: []int{0, 1},
		Args: []string{"--path=" + webRoot(st), "--skip-plugins", "--skip-themes", "config", "get", name, "--type=" + kind}})
	if err != nil || res.Code != 0 {
		return "", err
	}
	// Une ligne ; un avertissement de PHP peut la précéder.
	lines := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	return strings.TrimSpace(lines[len(lines)-1]), nil
}

// adaptWordPress écrit le wp-config.php du Staging s'il manque, puis remplace l'adresse de la
// production dans sa base. Rend ce qui reste à faire à la main.
func (s *Service) adaptWordPress(ctx context.Context, src *source, st *site.Site, dbs []databases.StagingDatabase) ([]module.StagingMessage, error) {
	source, err := s.wpGet(ctx, src.Site, "DB_NAME", "constant")
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(dbs, func(d databases.StagingDatabase) bool { return d.Source == source })
	if i < 0 {
		return []module.StagingMessage{message("WordPress uses the database %database%, which is not a database of this site in W3Panel: write wp-config.php and change the site address yourself.", "%database%", source)}, nil
	}
	conn, err := s.ownerOf(ctx, st.ID, dbs[i].Name)
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return []module.StagingMessage{message("The database %database% has no read and write user: write wp-config.php and change the site address yourself.", "%database%", dbs[i].Name)}, nil
	}
	network := "" // domaine du réseau de sites, en base
	if v, err := s.wpGet(ctx, src.Site, "MULTISITE", "constant"); err != nil {
		return nil, err
	} else if v != "" && v != "0" && !strings.EqualFold(v, "false") {
		if network, err = s.wpGet(ctx, src.Site, "DOMAIN_CURRENT_SITE", "constant"); err != nil {
			return nil, err
		}
		if network == "" {
			return nil, errors.New("DOMAIN_CURRENT_SITE is missing from the wp-config.php of the production site")
		}
	}
	root := webRoot(st)
	have, err := s.readable(ctx, root+"/wp-config.php", st.User)
	if err != nil {
		return nil, err
	}
	if !have {
		prefix, err := s.wpGet(ctx, src.Site, "table_prefix", "variable")
		if err != nil {
			return nil, err
		}
		if prefix == "" {
			return nil, errors.New("the table prefix cannot be read from the wp-config.php of the production site")
		}
		if err := s.Sites.WriteWordPressConfig(ctx, sitecreate.WordPressConfig{User: st.User, Root: root, DBHost: fmt.Sprintf("%s:%d", conn.Server.Host, conn.Server.Port),
			DBName: conn.Database, DBUser: conn.User, DBPassword: conn.Password, TablePrefix: prefix, MultiSite: network}); err != nil {
			return nil, err
		}
	} else if name, err := s.wpGet(ctx, st, "DB_NAME", "constant"); err != nil {
		return nil, err
	} else if name != conn.Database {
		// wp-config.php changé à la main : le remplacement écrirait dans une autre base, peut-être
		// celle de la production.
		return []module.StagingMessage{message("The wp-config.php of the staging site uses the database %other% instead of %database%: the site address was not changed.", "%other%", name, "%database%", conn.Database)}, nil
	}
	return nil, s.replaceAddress(ctx, src, st, network)
}

// replaceAddress remplace, dans toutes les tables du préfixe, les adresses et le dossier de la
// production par ceux du Staging. « guid » identifie un article et ne change jamais.
func (s *Service) replaceAddress(ctx context.Context, src *source, st *site.Site, network string) error {
	hosts := sitedomain.Implicit(src.DomainName)
	aliases, err := sitedomain.Aliases(ctx, s.DB, src.ID)
	if err != nil {
		return err
	}
	for _, a := range aliases {
		if !sitedomain.IsWildcard(a.Name) {
			hosts = append(hosts, a.Name)
		}
	}
	if network != "" && !slices.Contains(hosts, network) {
		hosts = append(hosts, network)
	}
	wp := func(name string, args ...string) error {
		base := []string{"--path=" + webRoot(st), "--skip-plugins", "--skip-themes"}
		if network != "" {
			base = append(base, "--url="+network)
		}
		_, err := s.Run.Run(ctx, system.Cmd{Name: name, Program: system.ProgWp, Args: append(base, args...), As: st.User, Timeout: time.Hour})
		return err
	}
	// Réseau de sites : la base importée porte le domaine de la production, WordPress ne s'y
	// retrouve qu'avec lui ; la constante passe au Staging à la fin.
	if network != "" {
		if err := wp("wp config set DOMAIN_CURRENT_SITE", "config", "set", "DOMAIN_CURRENT_SITE", network); err != nil {
			return err
		}
	}
	replace := func(from, to string, more ...string) error {
		return wp("wp search-replace", append(append([]string{"search-replace", from, to}, more...), "--skip-columns=guid", "--no-report")...)
	}
	everywhere := []string{"--all-tables-with-prefix"}
	for _, h := range hosts {
		// « //hôte » couvre http et https sans toucher aux adresses e-mail ; la seconde forme est
		// celle du JSON.
		if err := replace("//"+h, "//"+st.DomainName, everywhere...); err != nil {
			return err
		}
		if err := replace(`\/\/`+h, `\/\/`+st.DomainName, everywhere...); err != nil {
			return err
		}
	}
	folder, _ := folderOf(st)
	if err := replace(path.Join("/home", src.User, "htdocs", src.folder), path.Join("/home", st.User, "htdocs", folder), everywhere...); err != nil {
		return err
	}
	if network == "" {
		return nil
	}
	prefix, err := s.wpGet(ctx, st, "table_prefix", "variable")
	if err != nil {
		return err
	}
	if err := replace(network, st.DomainName, prefix+"blogs", prefix+"site"); err != nil {
		return err
	}
	return wp("wp config set DOMAIN_CURRENT_SITE", "config", "set", "DOMAIN_CURRENT_SITE", st.DomainName)
}
