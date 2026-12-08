package remotebackup

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
)

// obscureKey : clé fixe et publique de « rclone obscure » (bibliothèque lib/obscure de
// rclone) ; l'obscurcissement n'est pas un chiffrement, il évite seulement la lecture à l'œil.
var obscureKey = []byte{
	0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d,
	0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
	0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb,
	0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
}

// RevealPassword : mot de passe SFTP en clair à partir de sa forme obscurcie enregistrée
// (base64 URL sans remplissage de IV (16 octets) + AES-256-CTR), comme « rclone reveal ». Sert
// seulement au rappel des derniers caractères dans le formulaire.
func RevealPassword(obscured string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(obscured)
	if err != nil {
		return "", err
	}
	if len(raw) < aes.BlockSize {
		return "", errors.New("mot de passe obscurci trop court")
	}
	block, err := aes.NewCipher(obscureKey)
	if err != nil {
		return "", err
	}
	out := make([]byte, len(raw)-aes.BlockSize)
	cipher.NewCTR(block, raw[:aes.BlockSize]).XORKeyStream(out, raw[aes.BlockSize:])
	return string(out), nil
}
