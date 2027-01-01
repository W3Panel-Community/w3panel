package advproxy

import (
	"strconv"
	"strings"
	"testing"

	"w3panel/internal/proxyconf"
)

// Les messages qui citent une borne citent celle du code.
func TestMessagesNameTheBounds(t *testing.T) {
	for msg, bound := range map[string]int{MsgBackendsFull: proxyconf.MaxBackends, MsgWeightNotNumber: proxyconf.MaxWeight, MsgMaxConnsNotNumber: proxyconf.MaxConnections, MsgGroupsFull: proxyconf.MaxGroups} {
		if !strings.Contains(msg, " "+strconv.Itoa(bound)+" ") && !strings.Contains(msg, " "+strconv.Itoa(bound)+".") && !strings.Contains(msg, " "+strconv.Itoa(bound)+",") {
			t.Errorf("%q ne cite pas la borne %d", msg, bound)
		}
	}
	// Même texte que le refus de Config.Validate pour la même valeur.
	c, err := proxyconf.FromSimpleURL("http://192.0.2.10:8080")
	if err != nil {
		t.Fatal(err)
	}
	heavy := c.Clone()
	heavy.Groups[0].Backends[0].Weight = proxyconf.MaxWeight + 1
	if err := heavy.Validate(nil); err == nil || !strings.Contains(err.Error(), MsgWeightNotNumber) {
		t.Errorf("poids hors bornes : %v", err)
	}
	c.Groups[0].Backends[0].MaxConns = proxyconf.MaxConnections + 1
	if err := c.Validate(nil); err == nil || !strings.Contains(err.Error(), MsgMaxConnsNotNumber) {
		t.Errorf("limite hors bornes : %v", err)
	}
}

// Chaque durée et chaque état du cache que le moteur connaît a son texte dans l'onglet.
func TestCacheLabelsAreComplete(t *testing.T) {
	if len(cacheDurationLabels) != len(proxyconf.CacheDurationOrder) {
		t.Errorf("%d durées, %d textes", len(proxyconf.CacheDurationOrder), len(cacheDurationLabels))
	}
	for _, d := range proxyconf.CacheDurationOrder {
		if cacheDurationLabels[d] == "" {
			t.Errorf("durée %d sans texte", d)
		}
	}
	for _, s := range append(append([]string{}, proxyconf.CacheStates...), "OTHER") {
		if cacheStateBadges[s] == "" || cacheStateHints[s] == "" {
			t.Errorf("état %s sans pastille ou sans explication", s)
		}
	}
}
