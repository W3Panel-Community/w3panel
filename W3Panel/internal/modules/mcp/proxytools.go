package mcp

// Outils des reverse proxys (G-490) : routage, répartition et cache d'un site, lus et remplacés en
// un seul document JSON (EndpointHost.ReverseProxy). Mêmes contrôles que les onglets du panneau ;
// aucune adresse de backend nouvelle par MCP.

import (
	"context"
	"encoding/json"
	"errors"

	"w3panel/internal/module"
)

// eventProxyDocument : même événement que l'API et wpanelctl (siteproxy.EventDocument).
const eventProxyDocument = "SITE_REVERSE_PROXY_DOCUMENT"

func withReverseProxy(fn func(ctx context.Context, c *Client, p module.SiteReverseProxy, raw json.RawMessage) (string, string, error)) func(context.Context, *Client, json.RawMessage) (string, string, error) {
	return func(ctx context.Context, c *Client, raw json.RawMessage) (string, string, error) {
		if c.ReverseProxy == nil {
			return "", "", errors.New("mcp : reverse proxy du site indisponible")
		}
		p, err := c.ReverseProxy()
		if err != nil {
			return "", "", actionErr(err, "")
		}
		return fn(ctx, c, p, raw)
	}
}

func proxyTools() []Tool {
	return []Tool{
		{Name: "read_reverse_proxy", ReadOnly: true, Managers: true, Description: "Read the configuration of a reverse proxy site as JSON: backend groups (balancing method, backends with weight and role), routing rules (domain, path, group, preset, path rewriting, headers) and cache. " +
			"Only for sites of type reverse-proxy.",
			InputSchema: schema(nil, map[string]any{}),
			Handle: withReverseProxy(func(ctx context.Context, c *Client, p module.SiteReverseProxy, raw json.RawMessage) (string, string, error) {
				doc, err := p.Read(ctx)
				if err != nil {
					return "", "", actionErr(err, "")
				}
				return doc, "", nil
			})},
		{Name: "update_reverse_proxy", Managers: true, Description: "Replace the whole configuration of a reverse proxy site. Read it first with read_reverse_proxy, change that document and send it back complete; keep the previous one to be able to go back. " +
			"The panel writes the nginx vhost from it; nginx checks it, and the previous configuration is kept if anything is refused. " +
			"Every backend must already be in the current configuration: a new backend address can only be added in the panel.",
			InputSchema: schema([]string{"configuration"}, map[string]any{"configuration": map[string]any{"type": "object", "description": "Complete configuration, in the format of read_reverse_proxy."}}),
			Handle: withReverseProxy(func(ctx context.Context, c *Client, p module.SiteReverseProxy, raw json.RawMessage) (string, string, error) {
				var a struct {
					Configuration json.RawMessage `json:"configuration"`
				}
				if err := json.Unmarshal(raw, &a); err != nil {
					return "", "", errArgs
				}
				if len(a.Configuration) == 0 {
					return "", "", &ToolError{Code: "invalid_arguments", Message: "Missing argument: configuration."}
				}
				data, err := p.Update(ctx, a.Configuration)
				if err != nil {
					return "", "", actionErr(err, "")
				}
				c.audit(eventProxyDocument, data)
				return "Configuration saved and nginx reloaded.", "", nil
			})},
	}
}
