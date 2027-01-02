package databases

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/mysqladmin"
	"w3panel/internal/sqlserver"
)

// testCAPEM fabrique un certificat d'autorité autosigné, en PEM.
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca sql"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// L93 : le certificat d'autorité du serveur suit les options [client], réécrit en PEM propre
// (texte parasite et clés écartés) ; un PEM illisible est refusé.
func TestClientOptionsWithCA(t *testing.T) {
	ca := testCAPEM(t)
	sv := mysqladmin.Server{Host: "db.example", Port: 3306, User: "u", Password: "p"}
	plain, err := ClientOptions(sv)
	if err != nil || strings.Contains(string(plain), "BEGIN") {
		t.Fatalf("sans certificat : %q %v", plain, err)
	}
	sv.CA = "commentaire\nssl-verify-server-cert=0\n" + ca + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	out, err := ClientOptions(sv)
	if err != nil {
		t.Fatal(err)
	}
	if want := string(plain) + ca; string(out) != want {
		t.Fatalf("options :\n%s\nattendu :\n%s", out, want)
	}
	sv.CA = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	if _, err := ClientOptions(sv); err == nil {
		t.Fatal("certificat illisible accepté")
	}
}

// SEC2-03 (G-508) : pour le serveur de la machine, les scripts de dump reçoivent le socket à la
// place du port ; rien ne change pour les autres serveurs.
func TestConnInputLocalServer(t *testing.T) {
	old := sqlserver.LocalRoot
	t.Cleanup(func() { sqlserver.LocalRoot = old })
	input := func(engine, host string, port int) string {
		t.Helper()
		out, err := ConnInput(mysqladmin.Server{Engine: engine, Host: host, Port: port, User: "u", Password: "p"})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	sqlserver.LocalRoot = t.TempDir()
	if got := input(sqlserver.EngineMariaDB, "127.0.0.1", 3306); got != "[client]\nhost=\"127.0.0.1\"\nport=\"3306\"\nuser=\"u\"\npassword=\"p\"\n" {
		t.Errorf("MariaDB en conteneur : %q", got)
	}
	for _, p := range []string{"usr/sbin/mariadbd", "usr/lib/postgresql/18/bin/postgres"} {
		f := filepath.Join(sqlserver.LocalRoot, p)
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, nil, 0o755)
	}
	if got := input(sqlserver.EngineMariaDB, "127.0.0.1", 3306); got != "[client]\nhost=\"localhost\"\nsocket=\""+sqlserver.MySQLSocket()+"\"\nuser=\"u\"\npassword=\"p\"\n" {
		t.Errorf("MariaDB de la machine : %q", got)
	}
	if got := input(sqlserver.EnginePostgreSQL, "127.0.0.1", 5432); got != sqlserver.PostgreSQLSocketDir()+"\n5432\nu\np\n" {
		t.Errorf("PostgreSQL de la machine : %q", got)
	}
	if got := input(sqlserver.EnginePostgreSQL, "192.0.2.10", 5432); got != "192.0.2.10\n5432\nu\np\n" {
		t.Errorf("PostgreSQL distant : %q", got)
	}
}
