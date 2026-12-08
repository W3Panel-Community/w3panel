-- Migration 0043 : alertes fiables (ARC-30, G-411, docs/todo_alertes-fiables.md). Ajout seulement.
--
-- alert_delivery : file d'envoi des alertes, une ligne par notification et par canal.
--   notification_id : notification envoyée (ligne supprimée avec elle)
--   channel         : « email » ou « webhook »
--   state           : pending (à envoyer ou à reprendre), sent, failed (abandon après 24 h
--                     d'échecs), cancelled (canal retiré avant l'envoi)
--   attempts        : essais faits
--   next_try        : prochain essai (UTC) ; avancé de quelques minutes pendant un envoi (réservation)
--   created_at      : prise de la notification ; les reprises s'arrêtent 24 h après
--   sent_at         : envoi réussi
--   last_error      : dernière erreur, tronquée
CREATE TABLE alert_delivery (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    notification_id INTEGER NOT NULL REFERENCES notification (id) ON DELETE CASCADE,
    channel VARCHAR(16) NOT NULL,
    state VARCHAR(16) NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_try DATETIME NOT NULL,
    created_at DATETIME NOT NULL,
    sent_at DATETIME DEFAULT NULL,
    last_error VARCHAR(500) NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX alert_delivery_notification_channel ON alert_delivery (notification_id, channel);
CREATE INDEX alert_delivery_due ON alert_delivery (state, next_try);

-- alert_condition : problèmes en cours signalés par un contrôle qui relit tout l'état à chaque
-- passage (monitor:check, tasks:check).
--   source       : contrôle qui l'a vu (« monitor », « tasks »…) ; un passage ne ferme que ses problèmes
--   hash         : empreinte du sujet (notify.Hash)
--   subject      : sujet de la notification
--   opened_at    : apparition
--   last_seen    : dernier passage qui l'a vu
--   notified_at  : dernière notification (apparition ou rappel)
--   clean_passes : passages de suite sans le problème (fermé au seuil du contrôle)
CREATE TABLE alert_condition (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    source VARCHAR(32) NOT NULL,
    hash VARCHAR(255) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    opened_at DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    notified_at DATETIME NOT NULL,
    clean_passes INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX alert_condition_source_hash ON alert_condition (source, hash);

-- notification.local_only : notification du panneau seulement, jamais envoyée (abandon d'un
-- envoi : l'envoyer pourrait échouer de nouveau, en boucle).
-- notification.resolves : pour un message de retour (« Resolved », « Site back up »),
-- notification de l'alerte d'origine ; le retour part sur les canaux où elle est partie, même
-- sous le seuil de gravité (D2). NULL sinon ; mis à NULL si l'alerte d'origine est purgée.
ALTER TABLE notification ADD COLUMN local_only BOOLEAN NOT NULL DEFAULT 0;
ALTER TABLE notification ADD COLUMN resolves INTEGER DEFAULT NULL REFERENCES notification (id) ON DELETE SET NULL;
CREATE INDEX notification_hash_created ON notification (hash, created_at);
