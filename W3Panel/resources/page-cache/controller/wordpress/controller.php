<?php

// Contrôleur du cache de pages de W3Panel (nginx), pour WordPress (todo_cache-nginx.md, lot C3).
// Chargé avant chaque script PHP du site (auto_prepend_file) quand le cache est activé ; réglages
// dans settings.json, à côté de ce fichier. Remplacé à chaque mise à jour de W3Panel
// (wpanelctl cache:controllers:update) : ne pas le modifier.
//
// - Page gardée par nginx : en-tête X-Accel-Expires (durée du site), posé au moment de l'envoi,
//   quand le statut final est connu. Seulement si la page peut être gardée : visiteur non
//   connecté, pas de POST, ni adresse ni paramètre exclus, ni DONOTCACHEPAGE (WooCommerce :
//   panier, commande, compte), ni Cache-Control private, no-store ou no-cache, ni cookie posé, et
//   statut de la liste. nginx refuse de son côté un visiteur connecté, un POST, un cookie posé et
//   un statut hors liste : ce contrôleur décide seulement de ce qui peut l'être. Aucun en-tête de
//   cache n'est envoyé aux navigateurs : une purge ne pourrait pas les atteindre.
// - Purge du site entier quand un contenu change (article publié, modifié ou retiré, terme,
//   commentaire validé, menu, thème, personnalisation, extension, mise à jour), une fois par
//   requête, en fin de requête : adresse de purge du vhost, depuis la machine, avec le jeton du
//   site (que les autres comptes ne peuvent pas lire).
// - wpanel_cache_purge() : purge du site entier, pour un thème ou une extension.

define('WPANEL_PAGE_CACHE_WORDPRESS_CONTROLLER_VERSION', '1.0.0');
if (!defined('WPANEL_PAGE_CACHE_PURGE_URL')) {
    define('WPANEL_PAGE_CACHE_PURGE_URL', 'http://127.0.0.1/.wpanel-cache-purge/*');
}

final class WpanelPageCache
{
    // Statuts que nginx peut garder (même liste que $wpanel_cache_bad_status).
    const STATUSES = [200, 203, 204, 300, 301, 304, 404, 410, 414];
    private static $settings = [];
    private static $purgeQueued = false;

    public static function load(string $file): bool
    {
        if (!is_file($file)) {
            return false;
        }
        $settings = json_decode((string) @file_get_contents($file), true);
        if (!is_array($settings)) {
            return false;
        }
        self::$settings = $settings;
        return true === ($settings['enabled'] ?? false);
    }

    private static function lifetime(): int
    {
        $lifetime = (int) (self::$settings['cacheLifetime'] ?? 0);
        return $lifetime > 0 ? $lifetime : 0;
    }

    private static function excluded(): bool
    {
        foreach ((array) (self::$settings['excludedParams'] ?? []) as $param) {
            if (is_string($param) && '' !== $param && isset($_GET[$param])) {
                return true;
            }
        }
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
        if ('' === $uri) {
            return false;
        }
        foreach ((array) (self::$settings['excludes'] ?? []) as $exclude) {
            $exclude = trim((string) $exclude);
            if ('' === $exclude) {
                continue;
            }
            if ('^' === $exclude[0]) {
                $prefix = substr($exclude, 1);
                if ('' !== $prefix && 0 === strpos($uri, $prefix)) {
                    return true;
                }
            } elseif (false !== strpos($uri, $exclude)) {
                return true;
            }
        }
        return false;
    }

    // Page que le site lui-même marque comme privée ou qui pose un cookie.
    private static function privateResponse(): bool
    {
        foreach (headers_list() as $header) {
            if (1 === preg_match('/^Set-Cookie:/i', $header)) {
                return true;
            }
            if (1 === preg_match('/^Cache-Control:.*\b(private|no-store|no-cache)\b/i', $header)) {
                return true;
            }
        }
        return false;
    }

    private static function cacheable(): bool
    {
        if (0 === self::lifetime() || 'POST' === ($_SERVER['REQUEST_METHOD'] ?? 'GET') || !empty($_POST)) {
            return false;
        }
        if (defined('DONOTCACHEPAGE') && DONOTCACHEPAGE) {
            return false;
        }
        if (function_exists('is_user_logged_in') && is_user_logged_in()) {
            return false;
        }
        if (!in_array(http_response_code(), self::STATUSES, true)) {
            return false;
        }
        return !self::excluded() && !self::privateResponse();
    }

    // Rappel de header_register_callback : juste avant l'envoi des en-têtes.
    public static function sendHeaders(): void
    {
        if (self::cacheable()) {
            header('X-Accel-Expires: ' . self::lifetime());
        }
    }

    public static function queuePurge(): void
    {
        if (!self::$purgeQueued) {
            self::$purgeQueued = true;
            register_shutdown_function([self::class, 'purge']);
        }
    }

    // Purge du site entier. Rend true si nginx l'a acceptée.
    public static function purge(): bool
    {
        $token = (string) (self::$settings['purgeToken'] ?? '');
        $host = strtolower((string) (self::$settings['domain'] ?? ($_SERVER['SERVER_NAME'] ?? '')));
        if (1 !== preg_match('/^[0-9a-f]{32,128}$/', $token) || 1 !== preg_match('/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/', $host)) {
            error_log('W3Panel : purge du cache de pages impossible (jeton ou domaine absent des réglages)');
            return false;
        }
        $headers = ['Host: ' . $host, 'X-Wpanel-Purge-Token: ' . $token];
        $status = 0;
        if (function_exists('curl_init')) {
            $curl = curl_init();
            curl_setopt_array($curl, [
                CURLOPT_URL => WPANEL_PAGE_CACHE_PURGE_URL,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_PROXY => '',
                CURLOPT_CONNECTTIMEOUT_MS => 2000,
                CURLOPT_TIMEOUT_MS => 5000,
            ]);
            curl_exec($curl);
            $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        } else {
            // Extension curl retirée par l'administrateur : flux HTTP de PHP (get_headers : sans
            // $http_response_header, obsolète en PHP 8.5).
            $context = stream_context_create(['http' => ['header' => implode("\r\n", $headers), 'timeout' => 5, 'ignore_errors' => true, 'follow_location' => 0]]);
            $response = @get_headers(WPANEL_PAGE_CACHE_PURGE_URL, false, $context);
            if (is_array($response) && isset($response[0]) && 1 === preg_match('/^HTTP\/\S+\s+(\d{3})/', $response[0], $m)) {
                $status = (int) $m[1];
            }
        }
        if (200 !== $status) {
            error_log(sprintf('W3Panel : purge du cache de pages refusée (code %d)', $status));
            return false;
        }
        return true;
    }

    // Article publié, modifié ou retiré (passage par l'état « publish ») ; pas les révisions.
    public static function postStatus($new, $old, $post): void
    {
        if (is_object($post) && isset($post->post_type) && in_array($post->post_type, ['revision', 'customize_changeset', 'oembed_cache'], true)) {
            return;
        }
        if ('publish' === $new || 'publish' === $old) {
            self::queuePurge();
        }
    }

    // Commentaire publié tel quel (1 : approuvé d'office).
    public static function commentPosted($id, $approved): void
    {
        if (1 === $approved || '1' === $approved) {
            self::queuePurge();
        }
    }
}

function wpanel_cache_purge(): bool
{
    return WpanelPageCache::purge();
}

if (WpanelPageCache::load(__DIR__ . '/settings.json')) {
    header_register_callback([WpanelPageCache::class, 'sendHeaders']);
    // Actions de WordPress déclarées avant son chargement (forme reprise par
    // WP_Hook::build_preinitialized_hooks).
    $wpanelPurge = [WpanelPageCache::class, 'queuePurge'];
    $wpanelHooks = [
        'transition_post_status' => [[WpanelPageCache::class, 'postStatus'], 3],
        'comment_post' => [[WpanelPageCache::class, 'commentPosted'], 2],
        'wp_set_comment_status' => [$wpanelPurge, 0],
        'edit_comment' => [$wpanelPurge, 0],
        'created_term' => [$wpanelPurge, 0],
        'edited_term' => [$wpanelPurge, 0],
        'delete_term' => [$wpanelPurge, 0],
        'wp_update_nav_menu' => [$wpanelPurge, 0],
        'switch_theme' => [$wpanelPurge, 0],
        'customize_save_after' => [$wpanelPurge, 0],
        'activated_plugin' => [$wpanelPurge, 0],
        'deactivated_plugin' => [$wpanelPurge, 0],
        'upgrader_process_complete' => [$wpanelPurge, 0],
    ];
    foreach ($wpanelHooks as $wpanelHook => $wpanelCallback) {
        $GLOBALS['wp_filter'][$wpanelHook][10]['wpanel_page_cache'] = ['function' => $wpanelCallback[0], 'accepted_args' => $wpanelCallback[1]];
    }
    unset($wpanelPurge, $wpanelHooks, $wpanelHook, $wpanelCallback);
}
