-- Migration 0003 : dernier pas TOTP accepté par utilisateur (anti-rejeu, absent du PHP : S8).
-- Table propre au Go, ignorée par le PHP.
CREATE TABLE w3panel_mfa_state (
    user_id INTEGER PRIMARY KEY NOT NULL,
    last_time_slice INTEGER NOT NULL,
    CONSTRAINT fk_w3panel_mfa_state_user FOREIGN KEY (user_id) REFERENCES user (id) ON DELETE CASCADE
);
