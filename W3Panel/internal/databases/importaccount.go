package databases

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"w3panel/internal/mysqladmin"
)

// importAccountPrefix préfixe les comptes SQL temporaires d'import (nom accepté par
// mysqladmin et pgadmin : lettres, chiffres et tirets).
const importAccountPrefix = "lpimport-"

// ImportAccount crée sur le serveur de la base un compte SQL temporaire, en lecture-écriture
// sur cette seule base, pour importer un dump (audit AC-2). L'import se faisait avec le
// compte d'administration du serveur : le SQL du dump pouvait alors toucher toutes les bases
// et créer des comptes. Renvoie l'entrée de connexion du compte (ConnInput : options
// [client] ou lignes PostgreSQL) et la fonction qui le supprime ; après un succès, elle est
// à appeler dans tous les cas (elle ignore l'annulation du contexte, bornée à une minute).
func (s *Service) ImportAccount(ctx context.Context, serverID int64, database string) ([]byte, func(context.Context) error, error) {
	if s.Cipher == nil {
		return nil, nil, errors.New("APP_SECRET unreadable: database passwords cannot be decrypted.")
	}
	sv, err := s.server(ctx, `id = ?`, serverID)
	if err != nil {
		return nil, nil, err
	}
	user, password, err := randomImportCredentials()
	if err != nil {
		return nil, nil, err
	}
	drop, err := s.tempAccount(ctx, sv, user, password, mysqladmin.PermReadWrite, database)
	if err != nil {
		return nil, nil, err
	}
	opts, err := ConnInput(mysqladmin.Server{Engine: sv.Engine, Host: sv.Host, Port: sv.Port, User: user, Password: password, CA: sv.CA})
	if err != nil {
		return nil, nil, errors.Join(err, drop(ctx))
	}
	return opts, drop, nil
}

// tempAccount crée le compte temporaire user sur le serveur sv, avec les droits perm sur la
// seule base database, et renvoie la fonction qui le supprime : à appeler dans tous les cas
// (elle ignore l'annulation du contexte, bornée à une minute).
func (s *Service) tempAccount(ctx context.Context, sv *Server, user, password, perm, database string) (func(context.Context) error, error) {
	admin, err := s.admin(ctx, sv)
	if err != nil {
		return nil, err
	}
	defer admin.Close()
	if err := admin.CreateUser(ctx, user, password, perm, database); err != nil {
		_ = admin.DropUser(context.WithoutCancel(ctx), user, database) // création partielle (droits)
		return nil, err
	}
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		a, err := s.admin(ctx, sv)
		if err != nil {
			return err
		}
		defer a.Close()
		return a.DropUser(ctx, user, database)
	}, nil
}

// randomImportCredentials tire le nom et le mot de passe d'un compte d'import temporaire.
func randomImportCredentials() (user, password string, err error) {
	b := make([]byte, 8+24)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	return importAccountPrefix + hex.EncodeToString(b[:8]), hex.EncodeToString(b[8:]), nil
}
