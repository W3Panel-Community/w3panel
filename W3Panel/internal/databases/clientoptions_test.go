package databases

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"w3panel/internal/mysqladmin"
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
