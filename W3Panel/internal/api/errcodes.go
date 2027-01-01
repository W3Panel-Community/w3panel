package api

import (
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// errorStatus : statut HTTP de chaque code d'erreur de l'API, un seul par code (AX-39, audit du
// 22 nov. 2026). La spécification en tire la réponse « default » de chaque route (AX-42), et le
// banc d'essai des routes vérifie que toute erreur rendue y figure avec ce statut.
var errorStatus = map[string]int{
	// Requête mal formée.
	"INVALID_JSON": 400, "INVALID_IDEMPOTENCY_KEY": 400,
	// Authentification.
	"UNAUTHENTICATED": 401, "INVALID_API_KEY": 401, "API_KEY_EXPIRED": 401,
	// Droits.
	"INSUFFICIENT_SCOPE": 403, "INSUFFICIENT_ROLE": 403, "IP_NOT_ALLOWED": 403, "IP_NOT_ALLOWED_FOR_KEY": 403,
	"KEY_USER_DISABLED": 403, "PROXY_REQUIRED": 403,
	// Introuvable.
	"NOT_FOUND": 404, "ACCOUNT_NOT_FOUND": 404, "BACKUP_NOT_FOUND": 404, "CERTIFICATE_NOT_FOUND": 404, "CRON_JOB_NOT_FOUND": 404,
	"DATABASE_NOT_FOUND": 404, "DOMAIN_NOT_FOUND": 404, "FTP_ACCOUNT_NOT_FOUND": 404, "FINDING_NOT_FOUND": 404, "DATABASE_SERVER_NOT_FOUND": 404, "DATABASE_USER_NOT_FOUND": 404, "JOB_NOT_FOUND": 404,
	"LOG_FILE_NOT_FOUND": 404, "NOTE_NOT_FOUND": 404, "NOTIFICATION_NOT_FOUND": 404, "PATH_NOT_FOUND": 404, "SERVICE_NOT_FOUND": 404,
	"MODULE_DISABLED": 404, "SITE_NOT_FOUND": 404, "SITE_TYPE_NOT_FOUND": 404, "SNAPSHOT_NOT_FOUND": 404, "USER_NOT_FOUND": 404, "VHOST_TEMPLATE_NOT_FOUND": 404,
	"METHOD_NOT_ALLOWED": 405,
	// État incompatible ou opération en cours.
	"JOB_ALREADY_RUNNING": 409, "DOMAIN_IN_USE": 409, "DOMAIN_LIMIT": 409, "DOMAIN_SERVER_NAME_MISSING": 409, "DOMAIN_WILDCARD_UNAVAILABLE": 409, "DOMAIN_SITE_NOT_MIGRATED": 409, "DOMAIN_REDIRECTED": 409, "DOMAIN_WILDCARD_PRIMARY": 409, "ACCOUNT_TYPE_DISABLED": 409, "JOB_FINISHED": 409, "JOB_NOT_CANCELLABLE": 409, "IDEMPOTENCY_IN_PROGRESS": 409, "BACKUP_BUSY": 409, "SITE_BUSY": 409, "RESTORE_PENDING": 409, "BACKUP_DISABLED": 409,
	"BACKUP_NOT_CONFIGURED": 409, "CERTIFICATE_ACTIVE": 409, "CERTIFICATE_NOT_ACTIVE": 409, "CLOUDFLARE_IPS_UNAVAILABLE": 409,
	"FIREWALL_UNAVAILABLE": 409, "HTTPS_REQUIRED": 409, "LAST_ADMIN": 409, "NO_ACTIVE_DATABASE_SERVER": 409,
	"PROVIDER_CREDENTIAL_INVALID": 409, "PROVIDER_UNSUPPORTED": 409, "SFTP_PASSWORD_DISABLED": 409, "FTP_CLOSED": 409, "FTP_ACCOUNT_MAIN": 409, "FTP_ACCOUNT_LIMIT": 409, "SITE_EXCLUDED": 409,
	"SNAPSHOT_PROTECTED": 409, "SNAPSHOTS_UNAVAILABLE": 409, "VHOST_NEEDS_SETTINGS": 409, "NGINX_REJECTED": 409,
	"VHOST_TEMPLATE_EXISTS": 409, "VHOST_TEMPLATES_UNAVAILABLE": 409,
	"ANTIVIRUS_DISABLED": 409, "ANTIVIRUS_SCAN_PENDING": 409, "FINDING_ALREADY_HANDLED": 409, "ANTIVIRUS_FILE_MISSING": 409,
	"ANTIVIRUS_FILE_CHANGED": 409, "ANTIVIRUS_RESTORE_IMPOSSIBLE": 409, "ANTIVIRUS_RESTORE_TARGET_EXISTS": 409,
	"REVERSE_PROXY_MANUAL_VHOST": 409, "REVERSE_PROXY_CACHE_DISABLED": 409,
	"BODY_TOO_LARGE": 413, "UNSUPPORTED_MEDIA_TYPE": 415,
	// Saisie refusée.
	"VALIDATION_FAILED": 422, "ACTION_NOT_SUPPORTED": 422, "DNS_VALIDATION_REQUIRED": 422, "IDEMPOTENCY_KEY_REUSED": 422,
	"IDENTITY_INVALID": 422, "IDENTITY_REQUIRED": 422, "INVALID_BACKUP": 422, "INVALID_FILTER": 422, "INVALID_PAGINATION": 422,
	"INVALID_SORT": 422, "INVALID_PARAMETER": 422, "INVALID_VHOST": 422, "NOT_A_PHP_SITE": 422, "NOT_LETS_ENCRYPT": 422, "SSH_KEYS_NOT_SUPPORTED": 422,
	"UNKNOWN_ACTION": 422, "UNKNOWN_VHOST_TEMPLATE": 422, "VARNISH_NOT_CONFIGURED": 422, "PAGE_CACHE_DISABLED": 422,
	"NOT_A_REVERSE_PROXY": 422, "REVERSE_PROXY_INVALID": 422,
	"CONFIRMATION_REQUIRED": 428,
	"RATE_LIMITED":          429, "TOO_MANY_DOWNLOADS": 429, "TOO_MANY_FAILED_AUTH": 429, "TOO_MANY_JOBS": 429,
	"INTERNAL_ERROR": 500, "PROVIDER_ERROR": 502, "MODULE_ERROR": 502,
	"SECRET_UNAVAILABLE": 503, "SERVICE_STOPPING": 503, "MODULE_UNAVAILABLE": 503,
}

// jobErrorCodes : codes d'une tâche en échec (champ error.code de la tâche, jamais une réponse
// HTTP) ; une route peut les déclarer dans Errors.
var jobErrorCodes = map[string]bool{
	"JOB_FAILED": true, "INTERRUPTED": true, "CANCELLED": true, "BACKUP_BUSY": true, "CERTIFICATE_RATE_LIMITED": true, "DOMAIN_DNS_FAILED": true,
	"DOMAIN_NOT_THIS_SERVER": true, "FILE_NOT_FOUND": true, "LETSENCRYPT_UNAVAILABLE": true, "LETSENCRYPT_VALIDATION_FAILED": true,
	"NGINX_REJECTED": true, "NOT_LETS_ENCRYPT": true, "PATH_NOT_FOUND": true, "PATH_OUTSIDE_HOME": true, "RESTORE_FAILED": true, "SITE_BUSY": true, "SITE_EXISTS": true,
}

// IsJobErrorCode : code d'une tâche en échec.
func IsJobErrorCode(code string) bool { return jobErrorCodes[code] }

// ErrorStatus : statut HTTP du code d'erreur ; false si le code n'est pas dans la table.
func ErrorStatus(code string) (int, bool) {
	errorStatusMu.RLock()
	defer errorStatusMu.RUnlock()
	s, ok := errorStatus[code]
	return s, ok
}

// errorStatusMu : la table reçoit les codes des modules au démarrage (RegisterErrorCode).
var errorStatusMu sync.RWMutex

// RegisterErrorCode ajoute le code d'erreur d'un module (lot M0, G-332) à la table. Un code
// déjà connu avec un autre statut est refusé (un code, un statut : AX-39).
func RegisterErrorCode(code string, status int) error {
	errorStatusMu.Lock()
	defer errorStatusMu.Unlock()
	if old, ok := errorStatus[code]; ok && old != status {
		return fmt.Errorf("code d'erreur %s : déjà rendu en %d, pas en %d", code, old, status)
	}
	if status < 400 || status > 599 {
		return fmt.Errorf("code d'erreur %s : statut %d hors erreurs", code, status)
	}
	errorStatus[code] = status
	return nil
}

// errorCodesDoc : description de la réponse « default » d'une route : forme de l'erreur, puis
// les codes possibles groupés par statut.
func errorCodesDoc(codes []string) string {
	by := map[int][]string{}
	var job []string
	for _, c := range codes {
		st, ok := ErrorStatus(c)
		if !ok {
			if jobErrorCodes[c] && !slices.Contains(job, c) {
				job = append(job, c)
			}
			continue
		}
		if !strings.Contains(strings.Join(by[st], " "), c) {
			by[st] = append(by[st], c)
		}
	}
	var statuses []int
	for st := range by {
		statuses = append(statuses, st)
	}
	sort.Ints(statuses)
	var parts []string
	for _, st := range statuses {
		sort.Strings(by[st])
		parts = append(parts, strconv.Itoa(st)+" ("+http.StatusText(st)+") : `"+strings.Join(by[st], "`, `")+"`")
	}
	doc := "Erreur `{\"error\": {code, message, details, requestId}}`. Codes possibles : " + strings.Join(parts, " ; ") + "."
	if len(job) > 0 {
		sort.Strings(job)
		doc += " Tâche en échec (`error.code` de la tâche) : `" + strings.Join(job, "`, `") + "`."
	}
	return doc
}
