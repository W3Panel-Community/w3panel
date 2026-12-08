package system

import (
	"context"
	"strings"
	"sync"
)

// Fake enregistre les commandes au lieu de les exécuter (tests des cas d'usage).
// Responses associe un libellé de commande (Cmd.Name) à un résultat ou une erreur.
type Fake struct {
	mu        sync.Mutex
	Calls     []Cmd
	Responses map[string]FakeResponse
	// OnRun, s'il est défini, est appelé avant chaque commande (par exemple pour annuler
	// le contexte de l'opération à une étape donnée).
	OnRun func(Cmd)
}

// FakeResponse est le résultat simulé d'une commande.
type FakeResponse struct {
	Result Result
	Err    error
}

// Run enregistre c et renvoie la réponse prévue (succès vide par défaut). Comme
// exec.CommandContext, il refuse de lancer une commande dont le contexte est déjà annulé.
func (f *Fake) Run(ctx context.Context, c Cmd) (Result, error) {
	if f.OnRun != nil {
		f.OnRun(c)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, c)
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if r, ok := f.Responses[c.Name]; ok {
		if c.Output != nil {
			// Sortie en flux : envoyée à Output, comme Exec.
			_, _ = c.Output.Write(r.Result.Stdout)
			res := r.Result
			res.Stdout = nil
			return res, r.Err
		}
		return r.Result, r.Err
	}
	return Result{}, nil
}

// Snapshot renvoie une copie des commandes reçues (lecture concurrente sûre).
func (f *Fake) Snapshot() []Cmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Cmd(nil), f.Calls...)
}

// Reset oublie les commandes déjà lancées.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = nil
}

// Names renvoie les libellés des commandes reçues, dans l'ordre.
func (f *Fake) Names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.Calls))
	for i, c := range f.Calls {
		out[i] = c.Name
	}
	return out
}

// RootFile décompose une commande « w3panel-root file <opération> <chemin>… » (écriture,
// suppression, création de dossier ou renommage d'un fichier du système) : ok faux pour toute
// autre commande. Sert aux tests à retrouver ce qui est fait en root sur les fichiers.
func RootFile(c Cmd) (op string, paths []string, ok bool) {
	if c.Program != ProgRoot || c.As != AsRoot || len(c.Args) < 3 || c.Args[0] != "file" {
		return "", nil, false
	}
	return c.Args[1], c.Args[2:], true
}

// WrittenFile est un fichier écrit par WriteFile, reconstitué depuis les appels enregistrés.
type WrittenFile struct {
	Path    string // chemin final (cible du renommage)
	Content []byte
	// Install : commande qui crée le fichier : install vers un fichier temporaire (mode,
	// propriétaire, identité), ou « w3panel-root file write » pour un fichier écrit en root.
	Install Cmd
}

// WrittenFiles reconstitue, dans l'ordre des renommages, les fichiers écrits par WriteFile,
// quelle que soit la façon d'écrire : « w3panel-root file write » (root), install
// /dev/stdin (wpanel) ou install /dev/null puis dd (compte de site).
func WrittenFiles(calls []Cmd) []WrittenFile {
	pending := map[string]*WrittenFile{}
	var out []WrittenFile
	for _, c := range calls {
		n := len(c.Args)
		switch {
		case c.Program == ProgRoot && n == 3 && c.Args[0] == "file" && c.Args[1] == "write":
			out = append(out, WrittenFile{Path: c.Args[2], Content: c.Stdin, Install: c})
		case c.Program == ProgRoot && n == 4 && c.Args[0] == "file" && c.Args[1] == "rename":
			// Mise en place d'un certificat écrit sous un nom provisoire : rendu aussi sous son
			// nouveau chemin.
			for i := len(out) - 1; i >= 0; i-- {
				if out[i].Path == c.Args[2] {
					w := out[i]
					w.Path = c.Args[3]
					out = append(out, w)
					break
				}
			}
		case c.Program == ProgInstall && n >= 2 && (c.Args[n-2] == "/dev/stdin" || c.Args[n-2] == "/dev/null") && strings.Contains(c.Args[n-1], "/.w3panel-"):
			pending[c.Args[n-1]] = &WrittenFile{Content: c.Stdin, Install: c}
		case c.Program == ProgDd && n == 2 && strings.HasPrefix(c.Args[0], "of="):
			if w := pending[strings.TrimPrefix(c.Args[0], "of=")]; w != nil {
				w.Content = c.Stdin
			}
		case c.Program == ProgMv && n == 5 && c.Args[0] == "-f" && c.Args[1] == "-T":
			if w := pending[c.Args[3]]; w != nil {
				w.Path = c.Args[4]
				out = append(out, *w)
				delete(pending, c.Args[3])
			}
		case c.Program == ProgMv && n == 4 && c.Args[0] == "-T" && c.Args[1] == "--":
			// Move : un fichier écrit puis renommé (pose en deux temps, certificats) est aussi
			// rendu sous son nouveau chemin.
			for i := len(out) - 1; i >= 0; i-- {
				if out[i].Path == c.Args[2] {
					w := out[i]
					w.Path = c.Args[3]
					out = append(out, w)
					break
				}
			}
		}
	}
	return out
}

// Written renvoie la dernière écriture de path.
func Written(calls []Cmd, path string) (WrittenFile, bool) {
	files := WrittenFiles(calls)
	for i := len(files) - 1; i >= 0; i-- {
		if files[i].Path == path {
			return files[i], true
		}
	}
	return WrittenFile{}, false
}
