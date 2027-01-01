// Package sitelogs : journaux d'un site (liste, lecture des dernières lignes, analyse des
// formats nginx et PHP-FPM).
//
// Le service est choisi dans une liste fermée, le nom doit être un nom simple présent dans
// le dossier du service (« ../../… » refusé), et la lecture se fait sous l'identité de
// l'utilisateur du site, jamais en root : sinon tout utilisateur du panneau, y compris
// ROLE_USER, pourrait lire n'importe quel fichier du serveur.
package sitelogs

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/site"
	"w3panel/internal/system"
)

// Services : services de journaux lisibles (libellé, identifiant) ; dossier donné par
// logDirectory.
var Services = [][2]string{{"NGINX", "nginx"}, {"PHP-FPM", "php"}}

// ServicesOf : services proposés pour un type de site. Un reverse proxy n'a pas de PHP (G-478).
func ServicesOf(siteType string) [][2]string {
	if siteType == site.TypeReverseProxy {
		return Services[:1]
	}
	return Services
}

// LineChoices : nombres de lignes proposés (seules valeurs acceptées par Read).
var LineChoices = []int{10, 25, 50, 100, 250, 500, 1000, 2000, 5000, 10000}

// fileRe : nom de fichier affiché et lu (le nom vient du dossier de l'utilisateur du site
// et était inséré tel quel dans la page par JavaScript : XSS possible dans le PHP).
var fileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ErrInvalid : service, fichier ou nombre de lignes refusé.
var ErrInvalid = errors.New("journal refusé")

// validService indique si le service de journaux est connu (nginx, php…).
func validService(s string) bool {
	for _, v := range Services {
		if v[1] == s {
			return true
		}
	}
	return false
}

// logDirectory renvoie le dossier des journaux d'un service du site : nginx écrit hors du
// dossier personnel (system.SiteNginxLogDir, lisible par le groupe du site), PHP-FPM dans
// ~/logs/php.
func logDirectory(user, service string) string {
	if service == "nginx" {
		return system.SiteNginxLogDir(user)
	}
	return fmt.Sprintf("/home/%s/logs/%s", user, service)
}

// Files : journaux du service (noms contenant « .log », ordre de ls), limités aux noms
// simples (fileRe) ; ls est lancé sous l'identité de l'utilisateur du site.
func Files(ctx context.Context, run system.Runner, user, service string) ([]string, error) {
	if !validService(service) {
		return nil, ErrInvalid
	}
	res, err := run.Run(ctx, system.Cmd{Name: "liste des journaux", Program: system.ProgLs, Args: []string{"-1", "--", logDirectory(user, service)}, As: user, Timeout: system.DefaultTimeout})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(res.Stdout)), "\n") {
		if strings.Contains(l, ".log") && fileRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out, nil
}

// maxGzip : taille maximale d'un journal compressé lu (sortie d'une commande).
const maxGzip = system.MaxOutput

// maxGzipExpanded : volume décompressé parcouru au plus (bombe de compression) ; le journal est
// lu en flux, seules les dernières lignes demandées sont gardées en mémoire.
const maxGzipExpanded = 2 << 30

// ErrTooLarge : journal décompressé plus grand que maxGzipExpanded.
var ErrTooLarge = errors.New("journal compressé trop grand une fois décompressé")

// lastLines lit r jusqu'au bout et rend ses n dernières lignes (AX-8, audit de l'API du 22 nov.
// 2026 : les 64 premiers Mio décompressés étaient gardés, et les « dernières » lignes rendues
// venaient du milieu d'un gros journal, avec plus de 150 Mio de mémoire par requête).
func lastLines(r io.Reader, n int, limit int64) (string, error) {
	lr := &io.LimitedReader{R: r, N: limit + 1}
	br := bufio.NewReaderSize(lr, 64<<10)
	ring := make([]string, n)
	count := 0
	var cur []byte // début de la ligne en cours, maxLineLength octets au plus
	inLine := false
	for {
		chunk, err := br.ReadSlice('\n')
		if len(chunk) > 0 {
			inLine = true
			if room := maxLineLength - len(cur); room > 0 {
				cur = append(cur, chunk[:min(room, len(chunk))]...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // ligne plus longue que le tampon : la suite est lue sans être gardée
		}
		if inLine && (err == nil || err == io.EOF) {
			ring[count%n] = strings.TrimRight(string(cur), "\r\n")
			count++
			cur, inLine = cur[:0], false
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	if lr.N <= 0 {
		return "", ErrTooLarge
	}
	var out []string
	for i := max(0, count-n); i < count; i++ {
		out = append(out, ring[i%n])
	}
	return strings.TrimSpace(strings.Join(out, "\n")), nil
}

// maxLineLength : longueur gardée d'une ligne de journal (une ligne immense ne remplit pas la
// mémoire).
const maxLineLength = 64 << 10

// Read : dernières lignes du journal, sans espaces de bord. Le nombre de lignes doit figurer
// dans LineChoices et le fichier dans Files ; un journal compressé (.gz) est décompressé par
// le panneau (le PHP renvoyait des octets compressés), refusé au-delà de maxGzip.
func Read(ctx context.Context, run system.Runner, user, service, name string, lines int) (string, error) {
	if !slices.Contains(LineChoices, lines) {
		return "", ErrInvalid
	}
	files, err := Files(ctx, run, user, service)
	if err != nil {
		return "", err
	}
	if !slices.Contains(files, name) {
		return "", ErrInvalid
	}
	path := logDirectory(user, service) + "/" + name
	if strings.HasSuffix(name, ".gz") {
		res, err := run.Run(ctx, system.Cmd{Name: "lecture du journal", Program: system.ProgCat, Args: []string{"--", path}, As: user, Timeout: system.LongTimeout})
		if err != nil {
			return "", err
		}
		if res.Truncated {
			return "", fmt.Errorf("journal compressé de plus de %d Mo", maxGzip>>20)
		}
		zr, err := gzip.NewReader(bytes.NewReader(res.Stdout))
		if err != nil {
			return "", err
		}
		return lastLines(zr, lines, maxGzipExpanded)
	}
	res, err := run.Run(ctx, system.Cmd{Name: "lecture du journal", Program: system.ProgTail, Args: []string{"-n", strconv.Itoa(lines), "--", path}, As: user, Timeout: system.LongTimeout})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

// AccessEntry : ligne analysée d'un access.log de nginx.
type AccessEntry struct {
	NetworkClientIP, RemoteUser, Date, DateRaw, HTTPMethod, URL, HTTPVersion, HTTPStatusCode, NetworkBytes, HTTPReferer, HTTPUserAgent string
}

// accessRe : motif grok du PHP traduit pour RE2 (format « combined » de nginx).
var accessRe = regexp.MustCompile(`(\S+) - (\S+) \[(\d{1,2}/[A-Za-z]{3,9}/\d{2,4}:\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)? [+-]?\d+)\] "(\w+) (\S+) HTTP/([+-]?(?:\d+(?:\.\d+)?|\.\d+))" ([+-]?(?:\d+(?:\.\d+)?)) (?:([+-]?\d+(?:\.\d+)?)|-) "(.*?)" "(.*?)"`)

// ParseAccess : lignes conformes seulement ; date convertie dans le fuseau loc (laissée brute
// si illisible).
func ParseAccess(content string, loc *time.Location) []AccessEntry {
	var out []AccessEntry
	for _, line := range strings.Split(content, "\n") {
		m := accessRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		date := m[3]
		if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", date); err == nil {
			date = t.In(loc).Format("2006-01-02 15:04:05")
		}
		out = append(out, AccessEntry{NetworkClientIP: m[1], RemoteUser: m[2], Date: date, DateRaw: m[3], HTTPMethod: m[4], URL: m[5], HTTPVersion: m[6],
			HTTPStatusCode: m[7], NetworkBytes: m[8], HTTPReferer: m[9], HTTPUserAgent: m[10]})
	}
	return out
}

// nginxErrorRe : motif grok pour error.log de nginx, traduit pour RE2.
var nginxErrorRe = regexp.MustCompile(`(\d{2,4}[./](?:0?[1-9]|1[0-2])[./](?:0[1-9]|[12][0-9]|3[01]|[1-9]) (?:2[0123]|[01]?[0-9]):[0-5][0-9]:(?:[0-5][0-9]|60)(?:[:.,][0-9]+)?) \[(?:[Aa]lert|ALERT|[Tt]race|TRACE|[Dd]ebug|DEBUG|[Nn]otice|NOTICE|[Ii]nfo|INFO|[Ww]arn?(?:ing)?|WARN?(?:ING)?|[Ee]rr?(?:or)?|ERR?(?:OR)?|[Cc]rit?(?:ical)?|CRIT?(?:ICAL)?|[Ff]atal|FATAL|[Ss]evere|SEVERE|EMERG(?:ENCY)?|[Ee]merg(?:ency)?)\] [1-9][0-9]*#[+-]?\d+(?:\.\d+)?: \*[+-]?\d+(?:\.\d+)? .*, client: \S+, server: .*, request: .*`)

// ParseNginxError : lignes d'erreur liées à une requête (les autres sont ignorées, comme
// dans le PHP) ; seule la ligne brute est affichée.
func ParseNginxError(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if nginxErrorRe.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

// phpFpmRe : motif d'une entrée du journal PHP-FPM (non ancré :
// il suffit qu'une ligne de l'entrée y corresponde).
var phpFpmRe = regexp.MustCompile(`\[.*?\] .*?: .*`)

// ParsePHPFPM : entrées regroupées (une ligne commençant par « [ » ouvre une entrée, les
// suivantes s'y ajoutent) ; entrées conformes seulement.
func ParsePHPFPM(content string) []string {
	lines := strings.Split(content, "\n")
	var entries []string
	var cur []string
	for i, l := range lines {
		cur = append(cur, l)
		if i+1 == len(lines) || strings.HasPrefix(lines[i+1], "[") {
			entries = append(entries, strings.Join(cur, "\n"))
			cur = nil
		}
	}
	var out []string
	for _, e := range entries {
		if phpFpmRe.MatchString(e) {
			out = append(out, e)
		}
	}
	return out
}
