-- Node.js d'un site PHP (G-387) : version installée par nvm dans ~/.nvm du compte du site, pour
-- ses outils de construction (npm, Vite) ; vide : aucune. Le panneau ne sert pas d'application
-- Node.js pour un site PHP : nginx continue de passer par PHP-FPM.
ALTER TABLE php_settings ADD COLUMN nodejs_version VARCHAR(16) NOT NULL DEFAULT '';
