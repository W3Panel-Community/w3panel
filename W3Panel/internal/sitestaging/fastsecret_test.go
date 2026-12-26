package sitestaging

import _ "unsafe" // go:linkname

// Le chiffrement des mots de passe SQL est lent exprès (100 000 tours). Les essais d'ici en font des
// milliers : un seul tour dans ce programme d'essai. Le format réel est contrôlé par
// internal/secret (vecteurs de la bibliothèque PHP).
//
//go:linkname secretIterations w3panel/internal/secret.iterations
var secretIterations int

func init() { secretIterations = 1 }
