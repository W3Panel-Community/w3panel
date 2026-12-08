package mcp

// Informations du site, Node.js et Redis (G-426), prêtés par le cœur avec les droits de l'onglet
// Paramètres du site (EndpointHost.Settings). Les versions de PHP et de Python sont lues
// seulement (décisions D2 et D3 du 7 déc. 2026) ; Redis s'active et se désactive (D1), avec la
// limite fixée par l'administrateur, que le MCP ne change jamais.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"w3panel/internal/module"
)

// nodejsInstallTime : délai d'écriture de la réponse de set_nodejs_version (nvm : 3 minutes au
// plus, plus la relance de l'application).
const nodejsInstallTime = 5 * time.Minute

func withSettings(fn func(ctx context.Context, c *Client, s module.SiteSettings, raw json.RawMessage) (string, string, error)) func(context.Context, *Client, json.RawMessage) (string, string, error) {
	return func(ctx context.Context, c *Client, raw json.RawMessage) (string, string, error) {
		if c.Settings == nil {
			return "", "", errors.New("mcp : réglages du site indisponibles")
		}
		s, err := c.Settings()
		if err != nil {
			return "", "", actionErr(err, "")
		}
		return fn(ctx, c, s, raw)
	}
}

// emptyList : liste JSON vide plutôt que null.
func emptyList(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func settingsTools() []Tool {
	return []Tool{
		{Name: "get_site_info", ReadOnly: true, Description: "Describe the site: type (php, static, nodejs, python, reverse-proxy), main domain and other domains, served directory, " +
			"whether it is suspended, its PHP version and the PHP versions installed (PHP site), its Node.js version and the versions offered (PHP and Node.js sites), " +
			"its Python version and the Python versions installed (Python site), and its Redis (enabled, running, memory limit, Unix socket). Empty version: none or not applicable.",
			InputSchema: schema(nil, map[string]any{}),
			Handle: withSettings(func(ctx context.Context, c *Client, s module.SiteSettings, raw json.RawMessage) (string, string, error) {
				i, err := s.Info(ctx)
				if err != nil {
					return "", "", actionErr(err, "")
				}
				return asJSON(map[string]any{
					"type": i.Type, "domain": i.Domain, "aliases": emptyList(i.Aliases), "root_directory": i.RootDirectory, "suspended": i.Suspended,
					"php":    map[string]any{"version": i.PHPVersion, "installed": emptyList(i.PHPVersions)},
					"nodejs": map[string]any{"version": i.NodejsVersion, "offered": emptyList(i.NodejsVersions)},
					"python": map[string]any{"version": i.PythonVersion, "installed": emptyList(i.PythonVersions)},
					"redis":  map[string]any{"enabled": i.Redis.Enabled, "running": i.Redis.Running, "max_memory_mb": i.Redis.MaxMemoryMB, "socket": i.Redis.Socket},
				}), "", nil
			})},
		{Name: "set_nodejs_version", Description: "Install a Node.js version with nvm under the account of the site and make it the default one (PHP and Node.js sites only). " +
			"Only the versions offered by get_site_info are accepted. It can take up to 3 minutes. A Node.js site restarts its application. " +
			"The versions installed before are kept, so going back is quick. Node.js cannot be removed through MCP.",
			InputSchema: schema([]string{"version"}, map[string]any{"version": str("Major version, as listed in nodejs.offered by get_site_info (for example \"24\").")}),
			Handle: withSettings(func(ctx context.Context, c *Client, s module.SiteSettings, raw json.RawMessage) (string, string, error) {
				var a struct {
					Version *string `json:"version"`
				}
				if err := json.Unmarshal(raw, &a); err != nil {
					return "", "", errArgs
				}
				if a.Version == nil {
					return "", "", &ToolError{Code: "invalid_arguments", Message: "Missing argument: version."}
				}
				logged := truncate(*a.Version, maxName)
				if c.Extend != nil {
					c.Extend(nodejsInstallTime)
				}
				prev, err := s.SetNodejsVersion(ctx, *a.Version)
				if err != nil {
					return "", logged, actionErr(err, logged)
				}
				event := "SITE_PHP_NODEJS_UPDATE"
				if c.Site.Type == "nodejs" {
					event = "SITE_NODEJS_SETTINGS_UPDATE"
				}
				c.audit(event, map[string]any{"nodejsVersion": *a.Version, "previousNodejsVersion": prev})
				if prev == *a.Version {
					return "Node.js " + *a.Version + " was already the version of the site.", logged, nil
				}
				return "Node.js " + *a.Version + " is installed and is now the default version of the site.", logged, nil
			})},
		{Name: "set_redis", Description: "Enable or disable the Redis instance of the site (its own Unix socket, memory limit set by the administrator, which cannot be changed through MCP). " +
			"Disabling it stops the instance and empties its cache.",
			InputSchema: schema([]string{"enabled"}, map[string]any{"enabled": map[string]any{"type": "boolean", "description": "true to enable, false to disable."}}),
			Handle: withSettings(func(ctx context.Context, c *Client, s module.SiteSettings, raw json.RawMessage) (string, string, error) {
				var a struct {
					Enabled *bool `json:"enabled"`
				}
				if err := json.Unmarshal(raw, &a); err != nil {
					return "", "", errArgs
				}
				if a.Enabled == nil {
					return "", "", &ToolError{Code: "invalid_arguments", Message: "Missing argument: enabled."}
				}
				logged := "disable"
				if *a.Enabled {
					logged = "enable"
				}
				limit, err := s.SetRedis(ctx, *a.Enabled)
				if err != nil {
					return "", logged, actionErr(err, logged)
				}
				data := map[string]any{"redisEnabled": *a.Enabled}
				if !*a.Enabled {
					c.audit("SITE_REDIS_SETTINGS_UPDATE", data)
					return "Redis of the site disabled.", logged, nil
				}
				data["maxMemoryMb"] = limit
				c.audit("SITE_REDIS_SETTINGS_UPDATE", data)
				return fmt.Sprintf("Redis of the site enabled, memory limit %d MB.", limit), logged, nil
			})},
	}
}
