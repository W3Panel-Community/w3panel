-- Migration 0025 : quarantaine de l'antivirus (lot A3 de docs/todo_antivirus.md, G-222).
-- quarantine_id : entrée de la quarantaine gardée par root (/var/lib/w3panel/quarantine/
-- <compte>/<identifiant>) tant que la détection est « quarantined » ; sha256 : empreinte du
-- fichier mis en quarantaine. Une détection « ignored » ou « restored » n'est plus signalée
-- pour le même chemin et la même signature.
ALTER TABLE antivirus_finding ADD COLUMN quarantine_id VARCHAR(64) DEFAULT NULL;
ALTER TABLE antivirus_finding ADD COLUMN sha256 VARCHAR(64) DEFAULT NULL;
