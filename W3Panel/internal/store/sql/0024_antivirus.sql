-- Migration 0024 : antivirus des sites (lot A2 de docs/todo_antivirus.md, G-221).
-- antivirus_scan : une analyse d'un site. kind : full (tout htdocs et tmp) ou incremental
-- (fichiers créés ou modifiés depuis la dernière analyse réussie) ; status : queued
-- (demandée depuis le panneau, lancée par « wpanelctl antivirus:scan --queued »), running,
-- clean, infected, error ou postponed (mémoire insuffisante) ; files : fichiers analysés ;
-- skipped : fichiers non analysés (plus gros que la limite) ; signatures : version du moteur
-- et des signatures.
-- antivirus_finding : un fichier détecté. Une détection encore ouverte (status detected) du
-- même chemin et de la même signature est mise à jour (last_seen_at) au lieu d'être dupliquée.
-- status : detected, quarantined, restored, deleted ou ignored (lot A3).
-- antivirus_site : exclusions du site (chemins relatifs au dossier du compte, un par ligne).
-- Tout est supprimé avec le site.
CREATE TABLE antivirus_scan (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    kind VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    requested_by VARCHAR(180) DEFAULT NULL,
    created_at DATETIME NOT NULL,
    started_at DATETIME DEFAULT NULL,
    finished_at DATETIME DEFAULT NULL,
    files INTEGER NOT NULL DEFAULT 0,
    skipped INTEGER NOT NULL DEFAULT 0,
    found INTEGER NOT NULL DEFAULT 0,
    signatures VARCHAR(255) DEFAULT NULL,
    message CLOB DEFAULT NULL
);
CREATE INDEX antivirus_scan_site_idx ON antivirus_scan (site_id, id);
CREATE INDEX antivirus_scan_status_idx ON antivirus_scan (status);
CREATE TABLE antivirus_finding (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    scan_id INTEGER DEFAULT NULL REFERENCES antivirus_scan (id) ON DELETE SET NULL,
    path VARCHAR(4096) NOT NULL,
    signature VARCHAR(255) NOT NULL,
    status VARCHAR(16) NOT NULL,
    first_seen_at DATETIME NOT NULL,
    last_seen_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
CREATE INDEX antivirus_finding_site_idx ON antivirus_finding (site_id, status);
CREATE TABLE antivirus_site (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    exclusions CLOB NOT NULL DEFAULT '',
    updated_at DATETIME NOT NULL
);
