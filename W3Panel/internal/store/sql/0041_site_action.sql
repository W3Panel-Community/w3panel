-- Migration 0041 : actions personnalisées d'un site (G-404). Ajout seulement. Boutons écrits par
-- l'administrateur ou le gestionnaire de sites, affichés dans le menu burger et les tuiles de la
-- page du site, lancés par tous ceux qui ont accès au site : commandes shell sous le compte du
-- site (w3panel-root shell run), une exécution à la fois par bouton.
--   site_id          : site du bouton (un bouton ne vaut que pour son site)
--   label            : libellé (40 caractères au plus)
--   directory        : dossier de travail relatif au dossier du site ; vide : le dossier du site
--   commands         : commandes (siteshell.NormalizeScript)
--   last_state       : '' (jamais lancé), running, success, failure
--   last_started_at  : début du dernier lancement (UTC)
--   last_finished_at : fin du dernier lancement (UTC)
--   last_user        : compte du panneau qui l'a lancé
--   last_output      : cause d'un échec puis fin de la sortie (8 Kio)
CREATE TABLE w3panel_site_action (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    label VARCHAR(40) NOT NULL,
    directory VARCHAR(1024) NOT NULL DEFAULT '',
    commands TEXT NOT NULL,
    last_state VARCHAR(16) NOT NULL DEFAULT '',
    last_started_at DATETIME NULL,
    last_finished_at DATETIME NULL,
    last_user VARCHAR(255) NOT NULL DEFAULT '',
    last_output TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
CREATE INDEX w3panel_site_action_site ON w3panel_site_action (site_id);
