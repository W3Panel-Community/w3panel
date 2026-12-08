-- Module Git, migration 1 (docs/todo_module-git.md, §5.2, lot G1). Ajout seulement. Tables
-- rattachées au site (ON DELETE CASCADE) : supprimer un site efface ses données Git, même module
-- désactivé ou absent du binaire.
--
-- w3panel_git_key : clé SSH Ed25519 propre à un site (lot G2).
--   name            : nom choisi (unique par site)
--   public_key      : clé publique (ligne « ssh-ed25519 … nom »)
--   fingerprint     : empreinte SHA256
--   private_key     : clé privée chiffrée par app_secret (internal/secret), en plus par la
--                     passphrase si l'utilisateur en a mis une ; jamais en clair
--   has_passphrase  : 1 si la clé est chiffrée par une passphrase (demandée à chaque opération)
--   created_by      : utilisateur du panneau qui l'a créée
CREATE TABLE w3panel_git_key (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    name VARCHAR(64) NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint VARCHAR(128) NOT NULL,
    private_key TEXT NOT NULL,
    has_passphrase INTEGER NOT NULL DEFAULT 0,
    created_by VARCHAR(180) NOT NULL,
    created_at DATETIME NOT NULL,
    UNIQUE (site_id, name)
);

-- w3panel_site_git : dépôt relié à un site (un par site).
--   provider          : custom, github, gitlab, bitbucket
--   private           : 1 pour un dépôt privé (clé SSH du site)
--   url               : URL du dépôt, sans identifiants
--   key_id            : clé SSH du site (NULL : dépôt public) ; une clé en usage ne peut pas
--                       être supprimée (contrôle en fin d'instruction : la suppression du site
--                       retire les deux)
--   directory         : dossier du dépôt, relatif au dossier personnel du site
--   branch            : branche suivie
--   host_fingerprint  : empreinte d'hôte acceptée pour un serveur personnel
--   last_pull_at, last_pull_commit : dernière mise à jour réussie
--   state             : connected, check (à vérifier)
CREATE TABLE w3panel_site_git (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    provider VARCHAR(16) NOT NULL,
    private INTEGER NOT NULL DEFAULT 0,
    url VARCHAR(512) NOT NULL,
    key_id INTEGER REFERENCES w3panel_git_key (id),
    directory VARCHAR(1024) NOT NULL,
    branch VARCHAR(255) NOT NULL,
    host_fingerprint VARCHAR(128) NOT NULL DEFAULT '',
    last_pull_at DATETIME,
    last_pull_commit VARCHAR(64) NOT NULL DEFAULT '',
    state VARCHAR(16) NOT NULL DEFAULT 'connected',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

-- w3panel_git_operation : historique des opérations Git d'un site (200 dernières par site).
-- Aucun secret : URL sans identifiants, messages d'erreur nettoyés.
--   kind          : keygen, test, clone, attach, init, branch, pull, rollback, disconnect
--   result        : success, failure
--   duration_ms   : durée
--   commit_before, commit_after : commits avant et après (pull, rollback, branch)
CREATE TABLE w3panel_git_operation (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    user_name VARCHAR(180) NOT NULL,
    provider VARCHAR(16) NOT NULL DEFAULT '',
    url VARCHAR(512) NOT NULL DEFAULT '',
    branch VARCHAR(255) NOT NULL DEFAULT '',
    kind VARCHAR(16) NOT NULL,
    result VARCHAR(16) NOT NULL,
    started_at DATETIME NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    commit_before VARCHAR(64) NOT NULL DEFAULT '',
    commit_after VARCHAR(64) NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX w3panel_git_operation_site ON w3panel_git_operation (site_id, started_at);
