package sitecreate

import "w3panel/internal/siteusers"

// Hachages rapides dans les essais (G-244).
func init() { siteusers.BcryptCost = 4 }
