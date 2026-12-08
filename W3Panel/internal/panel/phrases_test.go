package panel

import (
	"strings"
	"testing"

	"w3panel/internal/siteusers"
)

// G-274 (LP-AUDIT-165) : les phrases de la conversion sont des messages à paramètres ; aucun
// nom ni nombre n'est mis dans le texte à traduire.
func TestPlanLinesParameters(t *testing.T) {
	plan := siteusers.LegacyPlan{User: "shop", ForeignFiles: 3, Accounts: []siteusers.LegacyAccount{
		{Kind: siteusers.SSH, UserName: "shop-ssh", Keys: 2, CrontabLines: 4},
		{Kind: siteusers.SFTP, UserName: "shop-sftp", Keys: 1},
		{Kind: siteusers.FTP, UserName: "shop-ftp"},
	}}
	for _, done := range []bool{false, true} {
		lines := planLines(plan, done)
		if len(lines) != 10 {
			t.Fatalf("%v : %d phrases : %+v", done, len(lines), lines)
		}
		for _, ph := range lines {
			for _, v := range []string{"shop", "/home/", "2 ", "3 ", "4 "} {
				if strings.Contains(ph.Msg, v) {
					t.Errorf("valeur %q dans le message %q", v, ph.Msg)
				}
			}
		}
		if lines[0].Params["%user%"] != "shop-ssh" || lines[0].Params["%kind%"] != "SSH" || lines[1].Params["%count%"] != "2" || !strings.HasPrefix(lines[2].Params["%directory%"], "/home/shop/") || !strings.HasSuffix(lines[2].Params["%directory%"], "/shop-ssh/") {
			t.Errorf("paramètres : %+v", lines[:3])
		}
	}
	// Gardées en base puis relues ; une ligne d'avant G-274 (texte) reste lisible.
	in := planLines(plan, true)
	back := decodePhrases(encodePhrases(in) + "\nancienne ligne")
	if len(back) != len(in)+1 || back[0].Params["%user%"] != "shop-ssh" || back[len(in)].Msg != "ancienne ligne" || back[len(in)].Params != nil {
		t.Fatalf("relecture : %+v", back)
	}
}
