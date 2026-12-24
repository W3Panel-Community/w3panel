// Commande w3panel-modtool : publication des modules externes officiels
// (todo_modules-officiels.md, lot O7), sur le poste de l'éditeur. Jamais livrée dans le paquet de
// W3Panel (packaging/build-deb.sh ne la compile pas).
//
//	w3panel-modtool keygen [--out <fichier>]
//	w3panel-modtool pubkey [--key <fichier>]
//	w3panel-modtool check <paquet.tar.gz>
//	w3panel-modtool pack --arch amd64|arm64 [--bin <programme>] [--out <dossier>] <dossier du module>
//	w3panel-modtool publish --dir <catalogue> --notes-en <texte> [--notes-fr <texte>] [--key <fichier>] [--dry-run] <paquet>…
//	w3panel-modtool verify [--key <fichier> | --public-key <base64>] <dossier ou https://…>
//
// La clé de signature est chiffrée par une phrase secrète (internal/modtool), lue au terminal
// sans écho ; par défaut ~/.config/w3panel-modules/signing.key.
package main

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"w3panel/internal/modtool"
)

const usage = `usage : w3panel-modtool <commande> [options]
  keygen  [--out <fichier>]                      crée la clé de signature (phrase secrète demandée)
  pubkey  [--key <fichier>]                      affiche la clé publique
  check   <paquet.tar.gz>                        contrôle un paquet comme w3panel-root
  pack    --arch amd64|arm64 [--bin <programme>] [--out <dossier>] <dossier du module>
  publish --dir <catalogue> --notes-en <texte> [--notes-fr <texte>] [--key <fichier>] [--dry-run] <paquet>…
  verify  [--key <fichier> | --public-key <base64>] <dossier ou https://…>`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "w3panel-modtool :", err)
		os.Exit(1)
	}
}

// defaultKey : fichier de clé par défaut.
func defaultKey() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "signing.key"
	}
	return filepath.Join(dir, "w3panel-modules", "signing.key")
}

func run(args []string, stdin io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	key := fs.String("key", defaultKey(), "fichier de clé")
	switch args[0] {
	case "keygen":
		outFile := fs.String("out", defaultKey(), "fichier de clé à créer")
		if err := parse(fs, args[1:], 0); err != nil {
			return err
		}
		return keygen(*outFile, stdin, out)
	case "pubkey":
		if err := parse(fs, args[1:], 0); err != nil {
			return err
		}
		file, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		pub, err := modtool.PublicKeyOf(file)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, modtool.EncodePublicKey(pub))
		return nil
	case "check":
		if err := parse(fs, args[1:], 1); err != nil {
			return err
		}
		pkg, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		r, err := modtool.Check(pkg)
		if err != nil {
			return err
		}
		report(out, r)
		return nil
	case "pack":
		arch := fs.String("arch", "", "architecture du programme (amd64 ou arm64)")
		dest := fs.String("out", ".", "dossier où écrire le paquet")
		bin := fs.String("bin", "", "programme compilé (le dossier est alors celui des sources du module)")
		if err := parse(fs, args[1:], 1); err != nil {
			return err
		}
		pkg, r, err := modtool.Pack(fs.Arg(0), *arch, *bin)
		if err != nil {
			return err
		}
		path := filepath.Join(*dest, r.FileName())
		if err := os.WriteFile(path, pkg, 0o644); err != nil {
			return err
		}
		fmt.Fprintln(out, path)
		report(out, r)
		return nil
	case "publish":
		dir := fs.String("dir", "", "dossier du catalogue (htdocs/modules du site de distribution)")
		en := fs.String("notes-en", "", "notes de version en anglais")
		fr := fs.String("notes-fr", "", "notes de version en français")
		dry := fs.Bool("dry-run", false, "montrer sans rien écrire")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" || fs.NArg() == 0 {
			return errors.New("--dir et au moins un paquet attendus")
		}
		var pkgs [][]byte
		for _, p := range fs.Args() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			pkgs = append(pkgs, b)
		}
		notes := map[string]string{}
		if *en != "" {
			notes["en"] = *en
		}
		if *fr != "" {
			notes["fr"] = *fr
		}
		priv, err := openKey(*key, stdin, out)
		if err != nil {
			return err
		}
		res, err := modtool.Publish(modtool.PublishOptions{Dir: *dir, Key: priv, Packages: pkgs, Notes: notes, Now: time.Now(), DryRun: *dry})
		if err != nil {
			return err
		}
		for _, c := range res.Changes {
			fmt.Fprintln(out, c)
		}
		if *dry {
			fmt.Fprintln(out, "essai : rien n'a été écrit")
		} else {
			fmt.Fprintf(out, "catalogue signé et publié (%s)\n", res.GeneratedAt.Format(time.RFC3339))
		}
		return nil
	case "verify":
		pubFlag := fs.String("public-key", "", "clé publique en base64 (à la place de --key)")
		if err := parse(fs, args[1:], 1); err != nil {
			return err
		}
		var pub ed25519.PublicKey
		var err error
		if *pubFlag != "" {
			pub, err = modtool.DecodePublicKey(*pubFlag)
		} else {
			var file []byte
			if file, err = os.ReadFile(*key); err == nil {
				pub, err = modtool.PublicKeyOf(file)
			}
		}
		if err != nil {
			return err
		}
		lines, err := modtool.Verify(fs.Arg(0), pub, time.Now())
		for _, l := range lines {
			fmt.Fprintln(out, l)
		}
		return err
	}
	return errors.New(usage)
}

// parse lit les options puis exige n arguments.
func parse(fs *flag.FlagSet, args []string, n int) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != n {
		return fmt.Errorf("%s : %d argument(s) attendu(s)\n%s", fs.Name(), n, usage)
	}
	return nil
}

func report(out io.Writer, r *modtool.Report) {
	m := r.Manifest
	fmt.Fprintf(out, "%s %s (%s), %d octets, sha256 %s\n", m.ID, m.Version, r.Arch, r.Size, r.SHA256)
	fmt.Fprintf(out, "permissions : %s\n", strings.Join(m.Permissions, ", "))
	for _, w := range r.Warnings {
		fmt.Fprintln(out, "avertissement :", w)
	}
}

func keygen(path string, stdin io.Reader, out io.Writer) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s existe déjà : jamais remplacé (une clé perdue ne se retrouve pas)", path)
	}
	pr := newPrompter(stdin, out)
	p1, err := pr.read("Phrase secrète (12 caractères au moins) : ")
	if err != nil {
		return err
	}
	p2, err := pr.read("Phrase secrète, encore : ")
	if err != nil {
		return err
	}
	if string(p1) != string(p2) {
		return errors.New("les deux phrases diffèrent")
	}
	file, pub, err := modtool.GenerateKey(p1)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(file); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(out, "Clé créée : %s (0600)\n", path)
	fmt.Fprintf(out, "Clé publique, à compiler dans W3Panel (extmodule.TrustedKeys) :\n%s\n", modtool.EncodePublicKey(pub))
	fmt.Fprintln(out, "Gardez une copie de ce fichier hors de cette machine, et la phrase secrète à part.")
	return nil
}

func openKey(path string, stdin io.Reader, out io.Writer) (ed25519.PrivateKey, error) {
	file, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := newPrompter(stdin, out).read("Phrase secrète de " + path + " : ")
	if err != nil {
		return nil, err
	}
	return modtool.OpenKey(file, p)
}

// prompter : lecture de la phrase secrète au terminal sans écho ; hors terminal (essais,
// scripts), la ligne suivante de l'entrée.
type prompter struct {
	fd  int // descripteur du terminal, -1 hors terminal
	in  *bufio.Reader
	out io.Writer
}

func newPrompter(stdin io.Reader, out io.Writer) *prompter {
	p := &prompter{fd: -1, in: bufio.NewReader(stdin), out: out}
	if f, ok := stdin.(*os.File); ok {
		if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
			p.fd = int(f.Fd())
		}
	}
	return p
}

func (p *prompter) read(prompt string) ([]byte, error) {
	if p.fd >= 0 {
		old, err := unix.IoctlGetTermios(p.fd, unix.TCGETS)
		if err != nil {
			return nil, err
		}
		fmt.Fprint(p.out, prompt)
		noEcho := *old
		noEcho.Lflag &^= unix.ECHO
		if err := unix.IoctlSetTermios(p.fd, unix.TCSETS, &noEcho); err != nil {
			return nil, err
		}
		defer func() {
			unix.IoctlSetTermios(p.fd, unix.TCSETS, old)
			fmt.Fprintln(p.out)
		}()
	}
	line, err := p.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return nil, errors.New("phrase secrète non lue")
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}
