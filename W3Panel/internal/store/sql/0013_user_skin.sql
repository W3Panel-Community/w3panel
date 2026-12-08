-- Migration 0013 : thème de l'interface choisi par chaque compte (décision G-112). Table propre
-- au Go. Sans ligne : thème par défaut (Nordique). Part avec le compte (clé étrangère).
--   skin : identifiant du thème (liste fermée de internal/uiskin)
CREATE TABLE w3panel_user_skin (
    user_id INTEGER PRIMARY KEY NOT NULL REFERENCES user (id) ON DELETE CASCADE,
    updated_at DATETIME NOT NULL,
    skin VARCHAR(32) NOT NULL
);
