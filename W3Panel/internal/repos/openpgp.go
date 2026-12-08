package repos

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// PrimaryFingerprints renvoie les empreintes (v4, SHA-1 en hexadécimal majuscule) des clés
// principales d'une clé publique OpenPGP, binaire ou en armure ASCII. Les sous-clés,
// identités et signatures sont ignorées. Seul ce calcul est fait ici : la vérification des
// signatures des dépôts reste le travail d'APT (Signed-By).
func PrimaryFingerprints(data []byte) ([]string, error) {
	if IsArmored(data) {
		decoded, err := dearmor(data)
		if err != nil {
			return nil, err
		}
		data = decoded
	}
	var out []string
	for len(data) > 0 {
		tag, body, rest, err := nextPacket(data)
		if err != nil {
			return nil, err
		}
		data = rest
		if tag != 6 { // paquet 6 : clé publique principale
			continue
		}
		if len(body) == 0 || body[0] != 4 {
			return nil, fmt.Errorf("clé OpenPGP de version %d non prise en charge", firstByteOrZero(body))
		}
		h := sha1.New()
		h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
		h.Write(body)
		out = append(out, strings.ToUpper(hex.EncodeToString(h.Sum(nil))))
	}
	if len(out) == 0 {
		return nil, errors.New("aucune clé publique OpenPGP")
	}
	return out, nil
}

// IsArmored indique si la clé est en armure ASCII (« -----BEGIN PGP PUBLIC KEY BLOCK----- »).
func IsArmored(data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
}

// dearmor décode tous les blocs en armure ASCII du fichier, mis bout à bout (certains
// éditeurs publient une clé par bloc). En-têtes et sommes CRC24 sont ignorés.
func dearmor(data []byte) ([]byte, error) {
	const begin, end = "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----"
	text := string(data)
	var out []byte
	for {
		start := strings.Index(text, begin)
		if start < 0 {
			break
		}
		stop := strings.Index(text[start:], end)
		if stop < 0 {
			return nil, errors.New("armure OpenPGP incomplète")
		}
		block, err := decodeArmorBody(text[start+len(begin) : start+stop])
		if err != nil {
			return nil, err
		}
		out = append(out, block...)
		text = text[start+stop+len(end):]
	}
	if len(out) == 0 {
		return nil, errors.New("armure OpenPGP vide")
	}
	return out, nil
}

// decodeArmorBody décode le corps d'un bloc en armure : en-têtes (« Comment: … ») jusqu'à
// la première ligne vide, base64, puis somme CRC24 (« =… ») ignorée.
func decodeArmorBody(body string) ([]byte, error) {
	var b64 strings.Builder
	inBody := false
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case !inBody && line == "":
			inBody = true // ligne vide : fin des en-têtes
		case !inBody && strings.Contains(line, ": "):
			continue // en-tête
		case strings.HasPrefix(line, "="):
			continue // somme de contrôle CRC24
		default:
			inBody = true
			b64.WriteString(line)
		}
	}
	return base64.StdEncoding.DecodeString(b64.String())
}

// nextPacket lit un paquet OpenPGP (ancien ou nouveau format d'en-tête, RFC 4880 §4.2).
func nextPacket(data []byte) (tag int, body, rest []byte, err error) {
	if len(data) < 2 || data[0]&0x80 == 0 {
		return 0, nil, nil, errors.New("paquet OpenPGP illisible")
	}
	var length, header int
	if data[0]&0x40 != 0 { // nouveau format
		tag = int(data[0] & 0x3f)
		switch first := int(data[1]); {
		case first < 192:
			length, header = first, 2
		case first < 224:
			if len(data) < 3 {
				return 0, nil, nil, errors.New("paquet OpenPGP tronqué")
			}
			length, header = (first-192)<<8+int(data[2])+192, 3
		case first == 255:
			if len(data) < 6 {
				return 0, nil, nil, errors.New("paquet OpenPGP tronqué")
			}
			length, header = int(data[2])<<24|int(data[3])<<16|int(data[4])<<8|int(data[5]), 6
		default:
			return 0, nil, nil, errors.New("longueur partielle OpenPGP non prise en charge")
		}
	} else { // ancien format
		tag = int(data[0]>>2) & 0x0f
		switch data[0] & 0x03 {
		case 0:
			length, header = int(data[1]), 2
		case 1:
			if len(data) < 3 {
				return 0, nil, nil, errors.New("paquet OpenPGP tronqué")
			}
			length, header = int(data[1])<<8|int(data[2]), 3
		case 2:
			if len(data) < 5 {
				return 0, nil, nil, errors.New("paquet OpenPGP tronqué")
			}
			length, header = int(data[1])<<24|int(data[2])<<16|int(data[3])<<8|int(data[4]), 5
		default:
			return 0, nil, nil, errors.New("longueur indéterminée OpenPGP non prise en charge")
		}
	}
	if length < 0 || header+length > len(data) {
		return 0, nil, nil, errors.New("paquet OpenPGP tronqué")
	}
	return tag, data[header : header+length], data[header+length:], nil
}

// firstByteOrZero renvoie le premier octet, ou 0 si vide (message d'erreur).
func firstByteOrZero(b []byte) byte {
	if len(b) == 0 {
		return 0
	}
	return b[0]
}
