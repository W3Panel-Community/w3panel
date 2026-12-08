package rootop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/tlsconf"
)

// ftpsHost : système de fichiers d'essai avec le module TLS et les certificats du panneau ;
// proftpd -t rend testCode.
func ftpsHost(t *testing.T, testCode int) (*Host, string, *[]string) {
	t.Helper()
	root := t.TempDir()
	write := func(path string, b []byte, mode os.FileMode) {
		os.MkdirAll(filepath.Dir(root+path), 0o755)
		if err := os.WriteFile(root+path, b, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(FTPSModule, []byte("module"), 0o644)
	tpl, err := os.ReadFile("../../resources/etc/proftpd/w3panel-tls.conf")
	if err != nil {
		t.Fatal(err)
	}
	write(FTPSConfigTemplate, tpl, 0o644)
	os.MkdirAll(root+"/etc/proftpd/conf.d", 0o755)
	c, k, err := tlsconf.SelfSigned([]string{"panel.test"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	write(panelCert, c, 0o644)
	write(panelKey, k, 0o600)
	var calls []string
	h := &Host{FSRoot: root, Chown: func(string, int, int) error { return nil },
		Capture: func(program string, args []string) ([]byte, int, error) {
			calls = append(calls, program+" "+strings.Join(args, " "))
			if program == progProftpd {
				return []byte("syntaxe"), testCode, nil
			}
			return nil, 0, nil
		}}
	return h, root, &calls
}

// FTPS (demande du 22 nov. 2026) : configuration et copie du certificat écrites, contrôlées par
// proftpd -t puis ProFTPD rechargé ; refus de proftpd -t : anciens fichiers remis ; « ensure »
// garde le réglage en place et ne recharge rien si tout est à jour ; sans module, refus (ou rien
// pour « ensure »).
func TestProftpdTLS(t *testing.T) {
	h, root, calls := ftpsHost(t, 0)
	if code, err := h.Proftpd([]string{"tls", "on"}, nil, nil); code != 0 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	conf, _ := os.ReadFile(root + FTPSConfigFile)
	for _, want := range []string{"LoadModule mod_tls.c", "TLSEngine on", "TLSRequired on", "TLSProtocol TLSv1.2 TLSv1.3", FTPSDir + "/cert.pem", FTPSDir + "/key.pem", "NoSessionReuseRequired"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("configuration sans %q :\n%s", want, conf)
		}
	}
	if st, err := os.Stat(root + FTPSDir + "/key.pem"); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("clé : %v %v", st, err)
	}
	if st, _ := os.Stat(root + FTPSDir); st.Mode().Perm() != 0o700 {
		t.Fatalf("dossier : %v", st.Mode())
	}
	if strings.Join(*calls, "|") != progProftpd+" -t|"+progSystemctl+" try-restart -- proftpd.service" {
		t.Fatalf("commandes : %v", *calls)
	}
	// « ensure » sans changement : rien de lancé ; après « off », « ensure » garde off.
	*calls = nil
	if code, err := h.Proftpd([]string{"tls", "ensure"}, nil, nil); code != 0 || err != nil || len(*calls) != 0 {
		t.Fatalf("ensure à jour : %d %v %v", code, err, *calls)
	}
	h.Proftpd([]string{"tls", "off"}, nil, nil)
	h.Proftpd([]string{"tls", "ensure"}, nil, nil)
	if conf, _ := os.ReadFile(root + FTPSConfigFile); !strings.Contains(string(conf), "  TLSRequired on\n") || !strings.Contains(string(conf), "\n  Port "+FTPPlainPort+"\n") {
		t.Fatalf("ensure a changé le réglage :\n%s", conf)
	}
	// G-201 : ancienne forme du mode mixte (« TLSRequired off », <IfGroup>) : « ensure » la
	// réécrit dans la forme actuelle (port 21 exigé, serveur du FTP en clair).
	os.WriteFile(root+FTPSConfigFile, []byte("<IfModule mod_tls.c>\n  TLSEngine on\n  TLSRequired off\n  <IfModule mod_ifsession.c>\n    <IfGroup !"+FTPPlainGroup+">\n      TLSRequired on\n    </IfGroup>\n  </IfModule>\n</IfModule>\n"), 0o644)
	h.Proftpd([]string{"tls", "ensure"}, nil, nil)
	if conf, _ := os.ReadFile(root + FTPSConfigFile); strings.Contains(string(conf), "TLSRequired off") || strings.Contains(string(conf), "<IfGroup !") || !strings.Contains(string(conf), "\n  Port "+FTPPlainPort+"\n") {
		t.Fatalf("ancien mode mixte non réécrit :\n%s", conf)
	}
	// proftpd -t refuse : anciens fichiers remis, pas de rechargement.
	bad, root2, calls2 := ftpsHost(t, 1)
	if code, err := bad.Proftpd([]string{"tls", "on"}, nil, nil); code == 0 || err == nil || !strings.Contains(err.Error(), "proftpd -t") {
		t.Fatalf("refus : %d %v", code, err)
	}
	if _, err := os.Stat(root2 + FTPSConfigFile); err == nil {
		t.Fatal("configuration refusée laissée en place")
	}
	if len(*calls2) != 1 {
		t.Fatalf("rechargé malgré le refus : %v", *calls2)
	}
	// Module absent.
	os.Remove(root + FTPSModule)
	if code, err := h.Proftpd([]string{"tls", "on"}, nil, nil); code != CodeRefused || err == nil {
		t.Fatalf("sans module : %d %v", code, err)
	}
	if code, err := h.Proftpd([]string{"tls", "ensure"}, nil, nil); code != 0 || err != nil {
		t.Fatalf("ensure sans module : %d %v", code, err)
	}
	for _, args := range [][]string{{"tls"}, {"tls", "maybe"}, {"ssl", "on"}} {
		if code, _ := h.Proftpd(args, nil, nil); code != CodeRefused {
			t.Errorf("%v accepté", args)
		}
	}
}

// Certificat : celui du domaine du panneau s'il est valable ; expiré ou absent, celui du
// panneau ; un lien à la place du fichier n'est pas suivi.
func TestProftpdTLSCertificateChoice(t *testing.T) {
	h, root, _ := ftpsHost(t, 0)
	c, k, _ := tlsconf.SelfSigned([]string{"panel.example.com"}, time.Hour, time.Now())
	os.WriteFile(root+panelCustomCert, c, 0o644)
	os.WriteFile(root+panelCustomKey, k, 0o600)
	h.Proftpd([]string{"tls", "on"}, nil, nil)
	got, _ := os.ReadFile(root + FTPSDir + "/cert.pem")
	if string(got) != string(c) {
		t.Fatal("certificat du domaine non pris")
	}
	exp, expK, _ := tlsconf.SelfSigned([]string{"panel.example.com"}, -time.Hour, time.Now())
	os.WriteFile(root+panelCustomCert, exp, 0o644)
	os.WriteFile(root+panelCustomKey, expK, 0o600)
	if code, err := h.Proftpd([]string{"tls", "on"}, nil, nil); code != 0 || err != nil {
		t.Fatalf("repli sur le certificat du panneau : %d %v", code, err)
	}
	main, _ := os.ReadFile(root + panelCert)
	if got, _ := os.ReadFile(root + FTPSDir + "/cert.pem"); string(got) != string(main) {
		t.Fatal("certificat expiré gardé au lieu de celui du panneau")
	}
	os.Remove(root + panelCustomCert)
	os.Symlink(root+panelCert, root+panelCustomCert)
	if _, err := h.readPEM(panelCustomCert); err == nil {
		t.Fatal("lien suivi")
	}
}

// Modèle FTPS du paquet (resources/etc/proftpd/w3panel-tls.conf, demande du 22 nov. 2026) :
// rendu exact (strict RSA avec chaîne, mixte EC sans chaîne) ; modèle abîmé refusé.
func TestFTPSConfigTemplate(t *testing.T) {
	tpl, err := os.ReadFile("../../resources/etc/proftpd/w3panel-tls.conf")
	if err != nil {
		t.Fatal(err)
	}
	body := func(b []byte) string { // sans les lignes de commentaire
		var out []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "#") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	// Port 21 : FTPS toujours exigé (G-201) ; FTP en clair : serveur virtuel à part, en mode mixte.
	head := "<IfModule !mod_tls.c>\n  LoadModule mod_tls.c\n</IfModule>\n<IfModule mod_tls.c>\n  TLSEngine on\n  TLSRequired on\n  TLSProtocol TLSv1.2 TLSv1.3\n"
	tail := "  TLSOptions NoSessionReuseRequired\n  TLSRenegotiate none\n  TLSVerifyClient off\n</IfModule>\n"
	strict, err := RenderFTPSConfig(tpl, true, false, true)
	if want := head + "  TLSRSACertificateFile " + FTPSDir + "/cert.pem\n  TLSRSACertificateKeyFile " + FTPSDir + "/key.pem\n  TLSCertificateChainFile " + FTPSDir + "/chain.pem\n" + tail; err != nil || body(strict) != want {
		t.Fatalf("strict : %v\n%s", err, strict)
	}
	mixed, err := RenderFTPSConfig(tpl, false, true, false)
	if want := head + "  TLSECCertificateFile " + FTPSDir + "/cert.pem\n  TLSECCertificateKeyFile " + FTPSDir + "/key.pem\n" + tail + body([]byte(plainFTPServer)); err != nil || body(mixed) != want {
		t.Fatalf("mixte : %v\n%s", err, mixed)
	}
	if strings.Contains(string(mixed), "TLSRequired off") || strings.Contains(string(mixed), "<IfGroup !") || strings.Count(string(mixed), "<VirtualHost 0.0.0.0>\n  Port "+FTPPlainPort+"\n") != 1 {
		t.Fatalf("mixte : port 21 non exigé ou serveur du FTP en clair absent :\n%s", mixed)
	}
	for name, bad := range map[string]string{
		"variable absente":   strings.Replace(string(tpl), "{{certificate}}\n", "", 1),
		"variable en double": string(tpl) + "{{certificate}}\n",
		"variable pas seule": strings.Replace(string(tpl), "{{plain_ftp_server}}\n", "  x {{plain_ftp_server}}\n", 1),
		"serveur absent":     strings.Replace(string(tpl), "{{plain_ftp_server}}\n", "", 1),
		"variable inconnue":  string(tpl) + "{{autre}}\n",
	} {
		if _, err := RenderFTPSConfig([]byte(bad), true, false, false); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
	// Modèle absent sur la machine : rien d'écrit.
	h, root, _ := ftpsHost(t, 0)
	os.Remove(root + FTPSConfigTemplate)
	if code, err := h.Proftpd([]string{"tls", "on"}, nil, nil); code == 0 || err == nil {
		t.Fatal("écrit sans modèle")
	}
	if _, err := os.Stat(root + FTPSConfigFile); err == nil {
		t.Fatal("configuration écrite sans modèle")
	}
}

// G-201 : le serveur virtuel du FTP en clair n'hérite pas de la configuration principale ; il
// reprend chaque directive de packaging/system/proftpd-w3panel.conf (sauf le groupe admis,
// FTPPlainGroup à la place de ftp-user), pour que le port à part ne soit pas moins enfermé.
func TestPlainFTPServerMatchesMainConfig(t *testing.T) {
	main, err := os.ReadFile("../../packaging/system/proftpd-w3panel.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(main), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "<") || strings.HasPrefix(l, "DenyAll") {
			continue
		}
		switch l {
		case "AllowGroup ftp-user":
			l = "AllowGroup " + FTPPlainGroup
		case "AllowGroup " + FTPVirtualGroup:
			l = "AllowGroup " + FTPVirtualPlainGroup // comptes FTPS des sites en clair (G-244)
		}
		// Masque des comptes des sites (G-243) : un niveau d'indentation de plus, dans le bloc
		// <IfGroup> du serveur virtuel.
		if !strings.Contains(plainFTPServer, "  "+l+"\n") && !strings.Contains(plainFTPServer, "      "+l+"\n") {
			t.Errorf("serveur du FTP en clair sans %q", l)
		}
	}
	if !strings.Contains(plainFTPServer, "<Limit LOGIN>\n    AllowGroup "+FTPPlainGroup+"\n    AllowGroup "+FTPVirtualPlainGroup+"\n    DenyAll\n  </Limit>") {
		t.Error("serveur du FTP en clair ouvert à d'autres comptes")
	}
}
