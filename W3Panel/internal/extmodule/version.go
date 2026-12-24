package extmodule

import (
	"regexp"
	"strconv"
)

// versionRe : MAJEUR.MINEUR.CORRECTIF, sans zéro en tête, sans suffixe.
var versionRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

// Version : version d'un module ou de W3Panel.
type Version [3]int

// ParseVersion lit MAJEUR.MINEUR.CORRECTIF.
func ParseVersion(s string) (Version, error) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return Version{}, invalid("version %q : MAJEUR.MINEUR.CORRECTIF attendu", s)
	}
	var v Version
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, nil
}

// String : forme MAJEUR.MINEUR.CORRECTIF.
func (v Version) String() string {
	return strconv.Itoa(v[0]) + "." + strconv.Itoa(v[1]) + "." + strconv.Itoa(v[2])
}

// Compare : -1, 0 ou 1.
func (v Version) Compare(o Version) int {
	for i := range v {
		switch {
		case v[i] < o[i]:
			return -1
		case v[i] > o[i]:
			return 1
		}
	}
	return 0
}

// CompareVersions compare deux versions écrites ; une version mal formée est plus ancienne
// que toute version bien formée.
func CompareVersions(a, b string) int {
	va, ea := ParseVersion(a)
	vb, eb := ParseVersion(b)
	switch {
	case ea != nil && eb != nil:
		return 0
	case ea != nil:
		return -1
	case eb != nil:
		return 1
	}
	return va.Compare(vb)
}
