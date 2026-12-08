package cloud

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Signature AWS Version 4, limitée à ce dont l'API EC2 a besoin : requête sans jeton de
// session, en-têtes simples, corps entièrement haché. Vérifiée contre le vecteur
// « get-vanilla » de la suite de tests d'AWS.

const sigV4Algorithm = "AWS4-HMAC-SHA256"

// sigV4Unsigned : en-têtes jamais signés (liste d'exclusion du SDK PHP, réduite aux en-têtes
// que Go peut envoyer).
var sigV4Unsigned = map[string]bool{
	"authorization": true, "user-agent": true, "content-length": true, "accept": true,
	"accept-encoding": true, "expect": true, "x-amzn-trace-id": true,
}

// hmacSHA256 calcule le HMAC-SHA256 de data avec la clé donnée (signature AWS v4).
func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// sha256Hex renvoie l'empreinte SHA-256 hexadécimale des octets.
func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// awsEscape : encodage RFC 3986 exigé par AWS (espace en %20, « ~ » laissé tel quel).
func awsEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// canonicalQuery construit la chaîne de requête canonique de la signature AWS v4.
func canonicalQuery(v url.Values) string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), v[k]...)
		sort.Strings(vals)
		for _, x := range vals {
			parts = append(parts, awsEscape(k)+"="+awsEscape(x))
		}
	}
	return strings.Join(parts, "&")
}

// SignV4 signe req (corps body) à l'instant t : pose X-Amz-Date et Authorization, et
// req.Host s'il est vide.
func SignV4(req *http.Request, body []byte, accessKey, secretKey, region, service string, t time.Time) {
	ldt := t.UTC().Format("20060102T150405Z")
	sdt := ldt[:8]
	req.Header.Set("X-Amz-Date", ldt)
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	headers := map[string][]string{"host": {req.Host}}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if !sigV4Unsigned[lk] {
			headers[lk] = append(headers[lk], v...)
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		vals := make([]string, len(headers[k]))
		for i, v := range headers[k] {
			vals[i] = strings.Join(strings.Fields(v), " ")
		}
		canonHeaders.WriteString(k + ":" + strings.Join(vals, ",") + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	creq := strings.Join([]string{req.Method, path, canonicalQuery(req.URL.Query()), canonHeaders.String(), signed, sha256Hex(body)}, "\n")
	scope := sdt + "/" + region + "/" + service + "/aws4_request"
	toSign := strings.Join([]string{sigV4Algorithm, ldt, scope, sha256Hex([]byte(creq))}, "\n")
	key := hmacSHA256([]byte("AWS4"+secretKey), sdt)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, service)
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", sigV4Algorithm+" Credential="+accessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}
