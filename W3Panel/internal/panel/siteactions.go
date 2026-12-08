package panel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/filemanager"
	"w3panel/internal/i18n"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteaction"
	"w3panel/internal/siteshell"
	"w3panel/internal/system"
	"w3panel/internal/web"
)

// Actions personnalisées d'un site (G-404) : boutons de commandes shell. L'administrateur et le
// gestionnaire de sites les écrivent dans la carte « Custom actions » de l'onglet Settings
// (POST /site/{domainName}/actions) ; tous ceux qui ont accès au site les voient dans le menu
// burger et les tuiles de la navigation du site (Layout/site.html.twig, siteActions()) et les
// lancent (POST /site/{domainName}/actions/{id}/run) ; la fenêtre suit l'état du lancement
// (GET /site/{domainName}/actions/{id}/status, G-409). Un bouton ne vaut que pour son site.

// Jetons CSRF : gestion des boutons, lancement.
const (
	siteActionsCSRF   = "site_actions"
	siteActionRunCSRF = "site_action_run"
)

// Événements du journal d'audit.
const (
	EventSiteActionCreate = "SITE_ACTION_CREATE"
	EventSiteActionUpdate = "SITE_ACTION_UPDATE"
	EventSiteActionDelete = "SITE_ACTION_DELETE"
	EventSiteActionRun    = "SITE_ACTION_RUN"
	EventSiteActionDone   = "SITE_ACTION_DONE"
)

// siteActionOpen : paramètre de l'adresse qui rouvre la fenêtre d'un bouton (après son lancement).
const siteActionOpen = "site-action"

func (p *Panel) siteActionStore() siteaction.Store { return siteaction.Store{DB: p.DB} }

// canManageSiteActions : l'administrateur et le gestionnaire de sites écrivent les boutons ; un
// client les voit et les lance seulement.
func canManageSiteActions(u *account.User) bool { return u != nil && u.SeesAllSites() }

// shellRoot : « w3panel-root shell run ».
func (p *Panel) shellRoot() siteaction.RootFunc {
	return func(ctx context.Context, stdin []byte, timeout time.Duration) ([]byte, error) {
		if p.System == nil {
			return nil, errors.New("opérations root indisponibles")
		}
		res, err := p.System.Run(ctx, system.Cmd{Name: "shell run", Program: system.ProgRoot, Args: []string{"shell", "run"},
			As: system.AsRoot, Stdin: stdin, Timeout: timeout})
		return res.Stdout, err
	}
}

// siteActionsMenu : siteActions(domaine) des gabarits : boutons du site pour le menu burger et
// les tuiles, avec leur dernier lancement. Site inconnu ou interdit : aucun.
func (p *Panel) siteActionsMenu(r *http.Request) func(domain string) []map[string]any {
	return func(domain string) []map[string]any {
		out := []map[string]any{}
		ctx := r.Context()
		u := CurrentUser(ctx)
		if u == nil {
			return out
		}
		repo := site.Repo{DB: p.DB}
		s, err := repo.ByDomain(ctx, domain)
		if err != nil || s == nil {
			return out
		}
		if ok, err := repo.CanAccess(ctx, u, s); err != nil || !ok {
			return out
		}
		list, err := p.siteActionStore().List(ctx, s.ID, p.Now())
		if err != nil {
			web.LoggerFrom(ctx).Error("actions du site", "site", s.DomainName, "erreur", err)
			return out
		}
		manager := canManageSiteActions(u)
		open := r.URL.Query().Get(siteActionOpen)
		loc := p.userLocation(r)
		for _, a := range list {
			id := strconv.FormatInt(a.ID, 10)
			m := map[string]any{
				"id": id, "label": a.Label, "dir": a.Dir, "state": a.State,
				"running":    a.State == siteaction.StateRunning,
				"hasStarted": !a.Started.IsZero(),
				"started":    a.Started.In(loc).Format("Jan 2, 2006 15:04:05"), // fuseau de l'utilisateur
				"user":       a.User,
				"output":     a.Output,
				"runAction":  "/site/" + s.DomainName + "/actions/" + id + "/run",
				"statusUrl":  "/site/" + s.DomainName + "/actions/" + id + "/status",
				"back":       r.URL.Path, // page où revenir après le lancement
				"minutes":    int(siteaction.Timeout / time.Minute),
				"open":       open == id,
				// Commandes montrées à ceux qui les écrivent seulement (elles peuvent contenir
				// des secrets de l'administrateur).
				"commands": "",
			}
			if manager {
				m["commands"] = a.Commands
			}
			out = append(out, m)
		}
		return out
	}
}

// siteActionsCard : carte « Custom actions » de l'onglet Settings (gestionnaires seulement ;
// nil sinon). draft : saisie refusée à réafficher dans sa fenêtre.
func (p *Panel) siteActionsCard(r *http.Request, s *site.Site, draft map[string]any) (map[string]any, error) {
	if !canManageSiteActions(CurrentUser(r.Context())) {
		return nil, nil
	}
	list, err := p.siteActionStore().List(r.Context(), s.ID, p.Now())
	if err != nil {
		return nil, err
	}
	dirs := p.siteActionDirs(r.Context(), s)
	items := make([]map[string]any, 0, len(list))
	for _, a := range list {
		choice, custom := siteActionDirChoice(dirs, a.Dir)
		items = append(items, map[string]any{"id": strconv.FormatInt(a.ID, 10), "label": a.Label, "dir": a.Dir, "dirChoice": choice, "customDir": custom,
			"commands": a.Commands, "state": a.State})
	}
	if draft != nil {
		draft["dirChoice"], draft["customDir"] = siteActionDirChoice(dirs, draft["dir"].(string))
	}
	// Nouveau bouton : dossier du site (htdocs/<premier élément de la racine web>) s'il existe.
	newChoice, newCustom := "custom", ""
	if len(dirs) > 0 {
		newChoice = dirs[0]
		if first, _, _ := strings.Cut(strings.Trim(s.RootDirectory, "/"), "/"); first != "" && slices.Contains(dirs, "htdocs/"+first) {
			newChoice = "htdocs/" + first
		}
	}
	return map[string]any{
		"action": "/site/" + s.DomainName + "/actions", "csrfId": siteActionsCSRF,
		"items": items, "count": len(items), "max": siteaction.MaxPerSite, "full": len(items) >= siteaction.MaxPerSite,
		"minutes": int(siteaction.Timeout / time.Minute), "draft": draft,
		"dirs": dirs, "newChoice": newChoice, "newCustom": newCustom,
	}, nil
}

// Dossiers proposés au choix du dossier de travail (G-406) : htdocs, puis ses sous-dossiers sur
// deux niveaux (htdocs/<domaine>/public compris), relatifs au dossier du site.
const (
	siteActionDirDepth = 2
	siteActionDirMax   = 200
)

// siteActionDirs : dossiers existants proposés pour le dossier de travail d'un bouton, lus sous
// le compte du site (liens et dossiers cachés exclus) ; vide si htdocs est absent ou illisible
// (« Other directory » reste possible).
func (p *Panel) siteActionDirs(ctx context.Context, s *site.Site) []string {
	if p.System == nil {
		return []string{}
	}
	j, err := filemanager.NewJail(s.User)
	if err != nil {
		return []string{}
	}
	list, err := p.fileManager().Dirs(ctx, j, "/htdocs", siteActionDirDepth, siteActionDirMax)
	if err != nil {
		return []string{}
	}
	out := []string{"htdocs"}
	for _, d := range list {
		if d = "htdocs/" + d; siteshell.CheckDir(d) == nil {
			out = append(out, d)
		}
	}
	return out
}

// siteActionDirChoice : option du select pour le dossier dir d'un bouton, ou « custom » avec dir
// s'il n'est pas proposé (dossier absent, dossier du site lui-même : dir vide).
func siteActionDirChoice(dirs []string, dir string) (choice, custom string) {
	if dir != "" && slices.Contains(dirs, dir) {
		return dir, ""
	}
	return "custom", dir
}

// siteActions : POST /site/{domainName}/actions (action add, update ou delete), administrateur
// et gestionnaire de sites seulement.
func (p *Panel) siteActions(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if !canManageSiteActions(CurrentUser(ctx)) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	sess := session.From(ctx)
	if !sess.ValidCSRF(siteActionsCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	back := "/site/" + s.DomainName + "/settings#site-actions"
	store := p.siteActionStore()
	now := p.Now()
	op := r.PostFormValue("action")
	var id int64
	if op == "update" || op == "delete" {
		var err error
		if id, err = strconv.ParseInt(r.PostFormValue("id"), 10, 64); err != nil || id <= 0 {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
	}
	tr := p.translator(r)
	switch op {
	case "add", "update":
		// Dossier choisi dans le select (G-406), ou saisi après « Other directory » ; contrôlé
		// comme une saisie dans les deux cas.
		dir := r.PostFormValue("directory")
		if c := r.PostFormValue("directoryChoice"); c != "" && c != "custom" {
			dir = c
		}
		in, msg := siteaction.Check(r.PostFormValue("label"), dir, r.PostFormValue("commands"))
		var err error
		if msg == "" {
			if op == "add" {
				id, err = store.Create(ctx, s.ID, in, now)
			} else {
				err = store.Update(ctx, s.ID, id, in, now)
			}
			if errors.Is(err, siteaction.ErrTooMany) {
				msg, err = siteaction.MsgTooMany, nil
			}
		}
		switch {
		case errors.Is(err, siteaction.ErrNotFound):
			http.Redirect(w, r, back, http.StatusFound)
			return
		case err != nil:
			p.actionFailed(r, err)
			http.Redirect(w, r, back, http.StatusFound)
			return
		case msg != "":
			// Saisie refusée : l'onglet Settings réaffiché, fenêtre rouverte avec la saisie.
			draft := map[string]any{"mode": op, "id": strconv.FormatInt(id, 10), "label": r.PostFormValue("label"),
				"dir": dir, "commands": r.PostFormValue("commands"), "error": tr(msg)}
			p.renderSiteSettings(w, r, s, draft)
			return
		}
		event, message := EventSiteActionCreate, "The action %label% has been added."
		if op == "update" {
			event, message = EventSiteActionUpdate, "The action %label% has been saved."
		}
		p.audit(r, event, map[string]any{"site": s.DomainName, "id": id, "label": in.Label, "directory": in.Dir, "commands": in.Commands})
		p.flashParams(r, "success", message, map[string]string{"%label%": in.Label})
	case "delete":
		a, err := store.Get(ctx, s.ID, id, now)
		if err == nil {
			err = store.Delete(ctx, s.ID, id)
		}
		switch {
		case errors.Is(err, siteaction.ErrNotFound):
		case err != nil:
			p.actionFailed(r, err)
		default:
			p.audit(r, EventSiteActionDelete, map[string]any{"site": s.DomainName, "id": id, "label": a.Label})
			p.flashParams(r, "success", "The action %label% has been deleted.", map[string]string{"%label%": a.Label})
		}
	default:
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, back, http.StatusFound)
}

// siteActionRun : POST /site/{domainName}/actions/{id}/run : tout utilisateur qui a accès au
// site lance un bouton de ce site, en arrière-plan ; refusé s'il tourne déjà.
func (p *Panel) siteActionRun(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	sess := session.From(ctx)
	if !sess.ValidCSRF(siteActionRunCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	store := p.siteActionStore()
	now := p.Now()
	a, err := store.Get(ctx, s.ID, id, now)
	if errors.Is(err, siteaction.ErrNotFound) {
		// Bouton d'un autre site, ou supprimé entre-temps.
		http.NotFound(w, r)
		return
	}
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	back := siteActionBack(s, r.PostFormValue("back"), id)
	u := CurrentUser(ctx)
	claimed, err := store.Claim(ctx, s.ID, id, u.UserName, now)
	switch {
	case err != nil:
		p.actionFailed(r, err)
		http.Redirect(w, r, back, http.StatusFound)
		return
	case !claimed:
		p.flashParams(r, "warning", "The action %label% is already running.", map[string]string{"%label%": a.Label})
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	php, _ := site.Repo{DB: p.DB}.PHPVersionOf(ctx, s.ID)
	p.audit(r, EventSiteActionRun, map[string]any{"site": s.DomainName, "id": id, "label": a.Label})
	c := requestClient(r)
	// Arrière-plan : la page n'attend pas jusqu'à 10 minutes. Contexte détaché de la requête
	// (gardé : journal), borné par la durée maximale de l'exécution.
	bg := context.WithoutCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		state, output := siteaction.Execute(bg, p.shellRoot(), s.User, php, a)
		end := p.Now()
		if err := store.Finish(bg, id, now, state, output, end); err != nil {
			web.LoggerFrom(bg).Error("fin d'une action du site", "site", s.DomainName, "erreur", err)
		}
		if err := account.RecordEvent(bg, p.DB, account.Event{Name: EventSiteActionDone, UserName: u.UserName, UserRole: u.Role,
			Data: map[string]any{"site": s.DomainName, "id": id, "label": a.Label, "result": state}, IP: c.IP, UserAgent: c.UserAgent, Time: end}); err != nil {
			web.LoggerFrom(bg).Error("journal d'audit", "erreur", err)
		}
	}()
	if p.siteActionWait != nil {
		p.siteActionWait(done)
	}
	p.flashParams(r, "success", "The action %label% has started.", map[string]string{"%label%": a.Label})
	http.Redirect(w, r, back, http.StatusFound)
}

// siteActionStatus : GET /site/{domainName}/actions/{id}/status (G-409) : état du dernier
// lancement, lu par la fenêtre ouverte tant que l'action tourne (web/src/siteaction.js) ; à la
// fin, la page redessine la fenêtre. Mêmes droits que la page du site ; bouton d'un autre site
// ou inconnu : 404. Ni sortie ni commandes : la fenêtre redessinée les montre selon les droits.
func (p *Panel) siteActionStatus(w http.ResponseWriter, r *http.Request) {
	s, ok := p.loadSite(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return
	}
	a, err := p.siteActionStore().Get(r.Context(), s.ID, id, p.Now())
	if errors.Is(err, siteaction.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]any{"ok": false})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "state": a.State, "running": a.State == siteaction.StateRunning})
}

// siteActionBack : page du site où revenir après un lancement (celle d'où vient le clic, sans
// sa requête), fenêtre du bouton rouverte ; toute autre adresse : l'onglet Settings.
func siteActionBack(s *site.Site, back string, id int64) string {
	prefix := "/site/" + s.DomainName
	u, err := url.Parse(back)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || strings.Contains(back, "\\") || strings.Contains(u.Path, "..") ||
		(u.Path != prefix && !strings.HasPrefix(u.Path, prefix+"/")) {
		u = &url.URL{Path: prefix + "/settings"}
	}
	return (&url.URL{Path: u.Path, RawQuery: siteActionOpen + "=" + strconv.FormatInt(id, 10)}).String()
}

// flashParams : message traduit avec ses paramètres.
func (p *Panel) flashParams(r *http.Request, kind, msg string, params map[string]string) {
	cat, _ := i18n.Default()
	session.From(r.Context()).AddFlash(kind, cat.Trans(msg, "messages", Locale(r.Context()), params))
}
