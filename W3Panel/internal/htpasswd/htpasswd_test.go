package htpasswd

import (
	"strings"
	"testing"
)

// Vecteurs : openssl passwd -6 et la spécification de Drepper (rounds personnalisés).
func TestCryptVectors(t *testing.T) {
	cases := []struct{ pw, setting, want string }{
		{"hello", "$6$saltsalt", "$6$saltsalt$YTeBOLnmm3CoeJTzBuijUEtOEWCqrw/nQ8/AeMmON4LGp3k0ZiMjC1OdqzWFUAfDQBvYkOch9BWtQTBcZ1E/p0"},
		{"x", "$6$abc", "$6$abc$K4v3HcZ8yAmpRfxML6S46NCcqy9r4/KdbQpFvqSWsBf4dgySOEOo1DHJTrmn2BsJK2aNmPN8Tfb826D2o9.z51"},
		{"un mot de passe très long qui dépasse soixante-quatre octets pour tester la boucle", "$6$0123456789abcdef",
			"$6$0123456789abcdef$g.W1oUntiVA2dlk0BSHRC3j3kpupXbp5rEZzXMM9H.HwbCW8SjSIw00uDXqj.g68hGExeJmourlLCoylPAq4/."},
		{"Hello world!", "$6$saltstring", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"Hello world!", "$6$rounds=10000$saltstringsaltstring", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"This is just a test", "$6$rounds=5000$toolongsaltstring", "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
	}
	for _, c := range cases {
		got, err := Crypt(c.pw, c.setting)
		if err != nil || got != c.want {
			t.Errorf("%q %s :\n %s\n %s", c.pw, c.setting, got, c.want)
		}
	}
}

func TestHash(t *testing.T) {
	h, err := Hash("secret")
	if err != nil || !IsHash(h) || len(h) != 3+16+1+86 {
		t.Fatalf("%q %v", h, err)
	}
	again, _ := Crypt("secret", h)
	if again != h {
		t.Fatal("vérification")
	}
	if h2, _ := Hash("secret"); h2 == h {
		t.Fatal("sel non aléatoire")
	}
	if IsHash("motdepasse") || !strings.HasPrefix(Line("bob", h), "bob:$6$") {
		t.Fatal("IsHash/Line")
	}
}
