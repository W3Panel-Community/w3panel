-- Migration 0021 : exclusions de la sauvegarde distante laissées par des sites supprimés (AG-23,
-- G-197). Jusqu'ici, la suppression d'un site gardait les exclusions de son dossier
-- (/home/<compte> et dessous) : l'enregistrement des réglages de la sauvegarde était ensuite
-- refusé, et un site recréé sous le même compte n'était jamais sauvegardé. Seules restent les
-- exclusions dont le compte est celui d'un site existant ; aucune : valeur vide, comme
-- l'enregistre le panneau. Valeur vide ou illisible : laissée telle quelle.
UPDATE config
SET value = COALESCE(NULLIF((
    SELECT json_group_array(e.value)
    FROM json_each(config.value) AS e
    WHERE e.type = 'text'
      AND substr(e.value, 1, 6) = '/home/'
      AND (CASE WHEN instr(substr(e.value, 7), '/') > 0
                THEN substr(e.value, 7, instr(substr(e.value, 7), '/') - 1)
                ELSE substr(e.value, 7) END) IN (SELECT user FROM site)
), '[]'), '')
WHERE "key" = 'remote_backup_excludes' AND value != '' AND json_valid(value);
