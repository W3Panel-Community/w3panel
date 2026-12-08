package siteusers

import (
	"crypto/rsa"
	"strings"

	"golang.org/x/crypto/ssh"

	"w3panel/internal/rootop"
)

// Contrôle des clés SSH saisies (demande de l'utilisateur, 24 nov. 2026 : vérifier à
// l'enregistrement que chaque clé est bien formée et montrer un exemple). Comptes SSH : une
// clé publique OpenSSH par ligne, options (from=, command=…) et commentaires « # » permis,
// comme dans un authorized_keys ; comptes SFTP : en plus, les règles de w3panel-root
// (rootop.CheckAuthorizedKeys : sans option ni commentaire seul, types et taille RSA).

// Messages des clés SSH (avec un exemple de format).
const (
	MsgSSHKeyFormat  = "This is not a valid SSH public key. Paste the public key (.pub file), one key per line, for example: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… user@computer"
	MsgSSHKeyPrivate = "This is a private key: paste the public key instead (the .pub file), for example: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… user@computer"
	MsgSSHKeyOptions = "Options in front of the key (from=, command=…) and comment lines are not accepted for SFTP accounts: one public key per line, for example: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… user@computer"
	MsgSSHKeyType    = "This SSH key type is not accepted for SFTP accounts: use ed25519, ECDSA or RSA of 3072 bits or more."
	MsgSSHKeyCount   = "Too many SSH keys: 50 at most."
)

// SSHKeyMessages : messages des clés refusées (vide : toutes correctes). sftp : règles des
// comptes SFTP en plus.
func SSHKeyMessages(keys string, sftp bool) []string {
	keys = NormalizeKeys(keys)
	if keys == "" {
		return nil
	}
	n := 0
	for _, l := range strings.Split(keys, "\n") {
		if strings.HasPrefix(l, "#") {
			if sftp {
				return []string{MsgSSHKeyOptions}
			}
			continue
		}
		if strings.Contains(l, "PRIVATE KEY") {
			return []string{MsgSSHKeyPrivate}
		}
		key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil || len(rest) > 0 {
			return []string{MsgSSHKeyFormat}
		}
		if n++; sftp && n > rootop.MaxSFTPKeys {
			return []string{MsgSSHKeyCount}
		}
		if !sftp {
			continue
		}
		if len(options) > 0 {
			return []string{MsgSSHKeyOptions}
		}
		if key.Type() == ssh.KeyAlgoRSA {
			if ck, ok := key.(ssh.CryptoPublicKey); ok {
				if pk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && pk.N.BitLen() < rootop.MinRSABits {
					return []string{MsgSSHKeyType}
				}
			}
		}
	}
	if sftp {
		// Dernier mot à w3panel-root (types acceptés) : refus sans message plus précis.
		if err := rootop.CheckAuthorizedKeys([]byte(keys)); err != nil {
			return []string{MsgSSHKeyType}
		}
	}
	return nil
}
