package certs

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	ca := newTestCA(t)
	key, crt := ca.pair(t, []string{"example.com", "www.example.com"}, time.Now().AddDate(0, 3, 0))
	otherKey, _ := ca.pair(t, []string{"other.com"}, time.Now().AddDate(0, 3, 0))
	rootPEM := pemOf("CERTIFICATE", ca.root.Raw)
	cases := []struct {
		name string
		c    Cert
		want map[string][]string
	}{
		{"vide", Cert{}, map[string][]string{FieldPrivateKey: {MsgNotBlank}, FieldCertificate: {MsgNotBlank}}},
		{"sans chaîne", Cert{KeyPEM: key, CertPEM: crt}, map[string][]string{}},
		{"espaces de bord", Cert{KeyPEM: "\n" + key + "\n\n", CertPEM: "  " + crt}, map[string][]string{}},
		{"chaîne continue", Cert{KeyPEM: key, CertPEM: crt, ChainPEM: ca.interPEM + "\n" + rootPEM}, map[string][]string{}},
		{"clé d'un autre certificat", Cert{KeyPEM: otherKey, CertPEM: crt}, map[string][]string{FieldPrivateKey: {MsgKeyMismatch}}},
		{"certificat illisible", Cert{KeyPEM: key, CertPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}, map[string][]string{FieldCertificate: {MsgCertFormat}}},
		// 24 nov. 2026 : clé illisible ou collée à la place du certificat, signalée sur son champ.
		{"clé privée illisible", Cert{KeyPEM: "ma clé", CertPEM: crt}, map[string][]string{FieldPrivateKey: {MsgKeyFormat}}},
		{"clé et certificat inversés", Cert{KeyPEM: crt, CertPEM: key}, map[string][]string{FieldPrivateKey: {MsgKeyFormat}, FieldCertificate: {MsgCertFormat}}},
		{"chaîne dans le désordre", Cert{KeyPEM: key, CertPEM: crt, ChainPEM: rootPEM + "\n" + ca.interPEM}, map[string][]string{FieldChain: {MsgChainFormat}}},
		{"chaîne sans bloc (ignorée comme le PHP)", Cert{KeyPEM: key, CertPEM: crt, ChainPEM: "texte"}, map[string][]string{}},
	}
	for _, c := range cases {
		if got := Validate(c.c); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s : %v, attendu %v", c.name, got, c.want)
		}
	}
}

func TestCleanDomains(t *testing.T) {
	got, err := CleanDomains([]string{" Example.com ", "", "www.example.com", "example.com", "  "})
	if err != nil || !reflect.DeepEqual(got, []string{"example.com", "www.example.com"}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{{}, {" "}, {"*.example.com"}, {"exa mple.com"}, {"-a.example.com"}, {"localhost"}, {"example.com/x"}} {
		if _, err := CleanDomains(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
	many := make([]string, MaxDomains+1)
	for i := range many {
		many[i] = strings.Repeat("a", i%50+1) + ".example" + string(rune('a'+i%26)) + ".com"
	}
	if _, err := CleanDomains(many); err == nil {
		t.Error("plus de 100 domaines acceptés")
	}
}

func TestDefaultDomains(t *testing.T) {
	for in, want := range map[string][]string{
		"example.com":       {"example.com", "www.example.com"},
		"www.example.co.uk": {"example.co.uk", "www.example.co.uk"},
		"shop.example.com":  {"shop.example.com"},
	} {
		if got := DefaultDomains(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s : %v", in, got)
		}
	}
}

func TestDaysToExpire(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]int{7*24*time.Hour + 11*time.Hour: 7, 7*24*time.Hour + 13*time.Hour: 8, -36 * time.Hour: -2, 0: 0} {
		if got := DaysToExpire(now.Add(d), now); got != want {
			t.Errorf("%v : %d, attendu %d", d, got, want)
		}
	}
}

func TestKeyAndCSR(t *testing.T) {
	key, der, csrPEM, err := NewKeyAndCSR([]string{"a.example.com", "b.example.com"}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, "-----BEGIN PRIVATE KEY-----") || !strings.HasPrefix(csrPEM, "-----BEGIN CERTIFICATE REQUEST-----") || len(der) == 0 {
		t.Fatal("PEM inattendu")
	}
	if _, err := ParsePrivateKey(key); err != nil {
		t.Fatal(err)
	}
}

func TestSplitChainAndFullChain(t *testing.T) {
	ca := newTestCA(t)
	k := newKey(t)
	leaf := ca.leaf(t, &k.PublicKey, []string{"example.com"}, time.Now().AddDate(0, 1, 0))
	c, chain, err := SplitChain([][]byte{leaf.Raw, ca.inter.Raw})
	if err != nil || chain != ca.interPEM {
		t.Fatalf("%v", err)
	}
	full := Cert{CertPEM: c, ChainPEM: chain}.FullChain()
	if full != c+"\n"+ca.interPEM {
		t.Error("fullchain")
	}
	if !reflect.DeepEqual(Domains(c), []string{"example.com"}) {
		t.Error("domaines")
	}
}
