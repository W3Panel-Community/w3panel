package mcp

// Outils de fichiers (lot M3, §4 du plan) : uniquement les opérations du gestionnaire de fichiers
// du panneau, prêtées par le cœur (EndpointHost.Files) et enfermées dans /home/<compte>/htdocs
// (D1). Aucun shell, aucune commande, aucune base, aucun réglage : ces outils n'existent pas.
// Chemins relatifs à la racine du site (« / »). Plafonds : D4 (8 Mio, 1 000 entrées) ; dossier
// non vide supprimé seulement avec recursive (D5).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"w3panel/internal/module"
)

// maxEntries : entrées rendues par list_files (D4).
const maxEntries = 1000

// fileArgs : arguments des outils (champs inconnus ignorés).
type fileArgs struct {
	Path          *string `json:"path"`
	NewPath       *string `json:"new_path"`
	Content       *string `json:"content"`
	ContentBase64 *string `json:"content_base64"`
	Mode          *string `json:"mode"`
	Recursive     bool    `json:"recursive"`
}

func pathProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// schema : schéma JSON d'arguments. « required » est omis quand il est vide : un « required »
// nul n'est pas du JSON Schema, et Claude Code refuse alors toute la liste des outils (vu à
// l'essai M4).
func schema(required []string, props map[string]any) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var (
	errArgs = &ToolError{Code: "invalid_arguments", Message: "Invalid arguments."}
)

// toolErr : erreur des fichiers du site en refus d'outil (message sans chemin du système).
func toolErr(err error, path string) error {
	var fe *module.FileError
	if errors.As(err, &fe) {
		return &ToolError{Code: fe.Code, Message: fe.Message, Path: path}
	}
	return &ToolError{Code: module.FileFailed, Message: "The operation failed.", Path: path}
}

// args : arguments décodés ; need : champs exigés.
func args(raw json.RawMessage, need ...string) (*fileArgs, error) {
	var a fileArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, errArgs
	}
	for _, n := range need {
		var missing bool
		switch n {
		case "path":
			missing = a.Path == nil
		case "new_path":
			missing = a.NewPath == nil
		case "content":
			missing = a.Content == nil
		case "content_base64":
			missing = a.ContentBase64 == nil
		case "mode":
			missing = a.Mode == nil
		}
		if missing {
			return nil, &ToolError{Code: "invalid_arguments", Message: "Missing argument: " + n + "."}
		}
	}
	return &a, nil
}

// cleanPath : chemin journalisé et rendu, « / » suivi des composants (le contrôle réel est fait
// par le gestionnaire de fichiers).
func cleanPath(p string) string {
	var parts []string
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			parts = append(parts, c)
		}
	}
	return truncate("/"+strings.Join(parts, "/"), maxLoggedPath)
}

func kind(i module.FileInfo) string {
	switch {
	case i.Link && i.Dir:
		return "link to directory"
	case i.Link:
		return "link"
	case i.Dir:
		return "directory"
	}
	return "file"
}

func infoJSON(i module.FileInfo) map[string]any {
	return map[string]any{"name": i.Name, "path": i.Path, "type": kind(i), "size": i.Size, "modified": i.Modified.Format(time.RFC3339), "mode": i.Mode}
}

func asJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// withFiles : outil qui travaille sur les fichiers du site du jeton.
func withFiles(fn func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error)) func(context.Context, *Client, json.RawMessage) (string, string, error) {
	return func(ctx context.Context, c *Client, raw json.RawMessage) (string, string, error) {
		if c.Files == nil {
			return "", "", errors.New("mcp : fichiers du site indisponibles")
		}
		f, err := c.Files()
		if err != nil {
			return "", "", err
		}
		return fn(ctx, f, raw)
	}
}

// fileTools : outils du lot M3.
func fileTools() []Tool {
	p := pathProp("Path relative to the root directory of the site, for example /index.php or /wp-content/themes.")
	return []Tool{
		{Name: "list_files", ReadOnly: true, Description: "List the files and directories directly inside a directory of the site (directories first, at most 1000 entries).",
			InputSchema: schema(nil, map[string]any{"path": pathProp("Directory, relative to the root directory of the site; default: /.")}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw)
				if err != nil {
					return "", "", err
				}
				dir := "/"
				if a.Path != nil {
					dir = *a.Path
				}
				list, more, err := f.List(ctx, dir, maxEntries)
				if err != nil {
					return "", cleanPath(dir), toolErr(err, cleanPath(dir))
				}
				entries := []any{}
				for _, i := range list {
					entries = append(entries, infoJSON(i))
				}
				return asJSON(map[string]any{"path": cleanPath(dir), "entries": entries, "truncated": more}), cleanPath(dir), nil
			})},
		{Name: "get_file_info", ReadOnly: true, Description: "Describe a file or directory of the site: type (file, directory, link), size, modification date, permissions.",
			InputSchema: schema([]string{"path"}, map[string]any{"path": p}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw, "path")
				if err != nil {
					return "", "", err
				}
				i, err := f.Stat(ctx, *a.Path)
				if err != nil {
					return "", cleanPath(*a.Path), toolErr(err, cleanPath(*a.Path))
				}
				return asJSON(infoJSON(i)), cleanPath(*a.Path), nil
			})},
		{Name: "read_file", ReadOnly: true, Description: "Read a UTF-8 text file of the site (8 MiB at most). For a binary file, use download_file.",
			InputSchema: schema([]string{"path"}, map[string]any{"path": p}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw, "path")
				if err != nil {
					return "", "", err
				}
				path := cleanPath(*a.Path)
				data, err := f.Read(ctx, *a.Path)
				if err != nil {
					return "", path, toolErr(err, path)
				}
				if !utf8.Valid(data) {
					return "", path, &ToolError{Code: "binary", Message: "This file is not UTF-8 text: use download_file.", Path: path}
				}
				return string(data), path, nil
			})},
		{Name: "write_file", Write: true, Description: "Create or replace a text file of the site with the given content (8 MiB at most). Missing directories are created. The content is checked by the antivirus of the server when it is enabled.",
			InputSchema: schema([]string{"path", "content"}, map[string]any{"path": p, "content": map[string]any{"type": "string", "description": "Full new content of the file."}}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw, "path", "content")
				if err != nil {
					return "", "", err
				}
				return write(ctx, f, *a.Path, []byte(*a.Content))
			})},
		{Name: "upload_file", Write: true, Description: "Create or replace a file of the site, binary or not, from base64 content (8 MiB at most once decoded). Missing directories are created. The content is checked by the antivirus of the server when it is enabled.",
			InputSchema: schema([]string{"path", "content_base64"}, map[string]any{"path": p, "content_base64": map[string]any{"type": "string", "description": "Content of the file, encoded in base64."}}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw, "path", "content_base64")
				if err != nil {
					return "", "", err
				}
				data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*a.ContentBase64))
				if err != nil {
					return "", cleanPath(*a.Path), &ToolError{Code: "invalid_arguments", Message: "content_base64 is not valid base64.", Path: cleanPath(*a.Path)}
				}
				return write(ctx, f, *a.Path, data)
			})},
		{Name: "download_file", ReadOnly: true, Description: "Read a file of the site, binary or not, as base64 (8 MiB at most).",
			InputSchema: schema([]string{"path"}, map[string]any{"path": p}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw, "path")
				if err != nil {
					return "", "", err
				}
				path := cleanPath(*a.Path)
				data, err := f.Read(ctx, *a.Path)
				if err != nil {
					return "", path, toolErr(err, path)
				}
				return base64.StdEncoding.EncodeToString(data), path, nil
			})},
		renameTool("rename_file", false), renameTool("rename_directory", true),
		{Name: "create_directory", Write: true, Description: "Create a directory in the site (its parent directory must exist).",
			InputSchema: schema([]string{"path"}, map[string]any{"path": p}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw, "path")
				if err != nil {
					return "", "", err
				}
				path := cleanPath(*a.Path)
				if err := f.MakeDir(ctx, *a.Path); err != nil {
					return "", path, toolErr(err, path)
				}
				return "Directory created: " + path, path, nil
			})},
		deleteTool("delete_file", false), deleteTool("delete_directory", true),
		{Name: "change_permissions", Write: true, Description: "Lower the permissions of one file or directory of the site (octal mode such as 644, 640 or 600). Only this entry changes, never what a directory contains. Permissions can only be lowered: a mode that adds a permission the entry does not have is refused. The root directory, the directory served by the website and its parent directories cannot be changed.",
			InputSchema: schema([]string{"path", "mode"}, map[string]any{"path": p, "mode": map[string]any{"type": "string", "description": "Octal mode, 3 or 4 digits: 644, 755, 640, 600."}}),
			Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
				a, err := args(raw, "path", "mode")
				if err != nil {
					return "", "", err
				}
				path := cleanPath(*a.Path)
				if err := f.Chmod(ctx, *a.Path, *a.Mode); err != nil {
					return "", path, toolErr(err, path)
				}
				return "Permissions of " + path + " set to " + strings.TrimSpace(*a.Mode) + ".", path, nil
			})},
	}
}

func write(ctx context.Context, f module.SiteFiles, path string, data []byte) (string, string, error) {
	clean := cleanPath(path)
	if len(data) > f.MaxSize() {
		return "", clean, &ToolError{Code: module.FileTooLarge, Message: fmt.Sprintf("The file is too large: %d bytes at most.", f.MaxSize()), Path: clean}
	}
	if err := f.Write(ctx, path, data); err != nil {
		return "", clean, toolErr(err, clean)
	}
	return fmt.Sprintf("Written: %s (%d bytes).", clean, len(data)), clean, nil
}

// renameTool : rename_file et rename_directory (même opération, type contrôlé).
func renameTool(name string, dir bool) Tool {
	what := "file"
	if dir {
		what = "directory"
	}
	return Tool{Name: name, Write: true, Description: "Rename or move a " + what + " of the site to a new path. Nothing is overwritten: the new path must not exist. The root directory, the directory served by the website and its parent directories cannot be renamed or moved.",
		InputSchema: schema([]string{"path", "new_path"}, map[string]any{"path": pathProp("Current path of the " + what + "."), "new_path": pathProp("New path of the " + what + ".")}),
		Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
			a, err := args(raw, "path", "new_path")
			if err != nil {
				return "", "", err
			}
			logged := cleanPath(*a.Path) + " -> " + cleanPath(*a.NewPath)
			i, err := f.Stat(ctx, *a.Path)
			if err != nil {
				return "", logged, toolErr(err, logged)
			}
			if err := checkKind(i, dir, logged); err != nil {
				return "", logged, err
			}
			if err := f.Move(ctx, *a.Path, *a.NewPath); err != nil {
				return "", logged, toolErr(err, logged)
			}
			return "Renamed: " + logged, logged, nil
		})}
}

// deleteTool : delete_file et delete_directory.
func deleteTool(name string, dir bool) Tool {
	props := map[string]any{"path": pathProp("Path of the file, relative to the root directory of the site.")}
	desc := "Delete a file of the site (a link is deleted, not its target)."
	if dir {
		props = map[string]any{"path": pathProp("Path of the directory, relative to the root directory of the site."),
			"recursive": map[string]any{"type": "boolean", "description": "Delete the directory with all its content; without it, only an empty directory is deleted."}}
		desc = "Delete a directory of the site. A directory that is not empty is deleted only with recursive set to true. The root directory, the directory served by the website and its parent directories cannot be deleted; their content can."
	}
	return Tool{Name: name, Write: true, Description: desc, InputSchema: schema([]string{"path"}, props),
		Handle: withFiles(func(ctx context.Context, f module.SiteFiles, raw json.RawMessage) (string, string, error) {
			a, err := args(raw, "path")
			if err != nil {
				return "", "", err
			}
			path := cleanPath(*a.Path)
			i, err := f.Stat(ctx, *a.Path)
			if err != nil {
				return "", path, toolErr(err, path)
			}
			if err := checkKind(i, dir, path); err != nil {
				return "", path, err
			}
			if err := f.Delete(ctx, *a.Path, dir && a.Recursive); err != nil {
				return "", path, toolErr(err, path)
			}
			return "Deleted: " + path, path, nil
		})}
}

// checkKind : un outil de fichier refuse un dossier, un outil de dossier refuse un fichier (un
// lien est traité comme un fichier : il est déplacé ou supprimé lui-même).
func checkKind(i module.FileInfo, dir bool, path string) error {
	isDir := i.Dir && !i.Link
	switch {
	case dir && !isDir:
		return &ToolError{Code: module.FileNotDirectory, Message: "This is not a directory: use the tool for files.", Path: path}
	case !dir && isDir:
		return &ToolError{Code: module.FileIsDirectory, Message: "This is a directory: use the tool for directories.", Path: path}
	}
	return nil
}
