package remotebackup

import "testing"

// Vecteurs produits par « rclone obscure - » (rclone v1.60.1 d'Ubuntu 26.04, VM aubundu1).
func TestRevealPassword(t *testing.T) {
	for obscured, want := range map[string]string{
		"hHt3Pq2a5PHY-4UTIrfP0iNtM58dpO69JRWv":        "hello123abc",
		"nuU40ONolBtB03CRa9coecDTRw7xQl_uwpTzvdsSKac": "Pa ss-éàü!xyz",
	} {
		if got, err := RevealPassword(obscured); err != nil || got != want {
			t.Errorf("RevealPassword(%q) = %q, %v ; attendu %q", obscured, got, err, want)
		}
	}
	for _, bad := range []string{"", "court", "pas du base64 !"} {
		if _, err := RevealPassword(bad); err == nil {
			t.Errorf("RevealPassword(%q) accepté", bad)
		}
	}
}
