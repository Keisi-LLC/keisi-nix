package hub

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"reflect"
	"strings"
)

// The two kinds of page are two separate registries of templates, parsed
// from two separate directories, rendered by two separate functions that set
// two different Content-Security-Policies:
//
//   - templates/script/*.html: pages that load one static script from the
//     hub. renderScript takes only a scriptView, and each page is registered
//     with its one view type (scriptViews); views.go's types hold only
//     package safe's types, numbers, booleans and times (a test walks them).
//   - templates/text/*.html: pages that may show repo text; renderText sets
//     a policy that forbids every script, and a test checks no text template
//     has a <script>, an event handler attribute or a javascript: URL.
//
// templates/layout.html is shared and carries no script.

//go:embed templates static
var assets embed.FS

type scriptPage string
type textPage string

const (
	pageLogin     scriptPage = "login"
	pageEnroll    scriptPage = "enroll"
	pageDashboard scriptPage = "dashboard"
	pageApprove   scriptPage = "approve"
)

const (
	pageReview   textPage = "review"
	pageDiff     textPage = "diff"
	pageItem     textPage = "item"
	pageJob      textPage = "job"
	pageHistory  textPage = "history"
	pageRefused  textPage = "refused"
	pageProblems textPage = "problems"
	pageError    textPage = "error"
)

// scriptViews is the one view type each script page renders.
var scriptViews = map[scriptPage]scriptView{
	pageLogin:     loginView{},
	pageEnroll:    enrollView{},
	pageDashboard: dashboardView{},
	pageApprove:   approveView{},
}

var textPages = []textPage{pageReview, pageDiff, pageItem, pageJob, pageHistory, pageRefused, pageProblems, pageError}

// Content-Security-Policies.
const (
	cspScript = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
		"manifest-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	cspText = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)

var funcs = template.FuncMap{
	"add": func(a, b int) int { return a + b },
	"sub": func(a, b int) int { return a - b },
}

func parsePage(dir, name string) (*template.Template, error) {
	return template.New("layout.html").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+dir+"/"+name+".html")
}

func (s *Server) loadTemplates() error {
	s.scriptPages = map[scriptPage]*template.Template{}
	s.textPages = map[textPage]*template.Template{}
	for p := range scriptViews {
		t, err := parsePage("script", string(p))
		if err != nil {
			return fmt.Errorf("hub: template %s: %w", p, err)
		}
		s.scriptPages[p] = t
	}
	for _, p := range textPages {
		t, err := parsePage("text", string(p))
		if err != nil {
			return fmt.Errorf("hub: template %s: %w", p, err)
		}
		s.textPages[p] = t
	}
	// Every file in each directory is registered, and nothing else.
	for dir, n := range map[string]int{"script": len(s.scriptPages), "text": len(s.textPages)} {
		files, err := fs.Glob(assets, "templates/"+dir+"/*")
		if err != nil || len(files) != n {
			return fmt.Errorf("hub: templates/%s holds %d files, %d registered", dir, len(files), n)
		}
	}
	return nil
}

// renderScript renders a script page. v must be the page's registered view
// type, so a page cannot be handed data of another shape.
func (s *Server) renderScript(w http.ResponseWriter, status int, p scriptPage, v scriptView) {
	t, ok := s.scriptPages[p]
	want, ok2 := scriptViews[p]
	if !ok || !ok2 || reflect.TypeOf(v) != reflect.TypeOf(want) {
		panic("hub: renderScript: page and view type do not match")
	}
	s.render(w, status, t, cspScript, v)
}

// renderText renders a text page: no script can run on it.
func (s *Server) renderText(w http.ResponseWriter, status int, p textPage, v any) {
	t, ok := s.textPages[p]
	if !ok {
		panic("hub: renderText: unknown page")
	}
	s.render(w, status, t, cspText, v)
}

func (s *Server) render(w http.ResponseWriter, status int, t *template.Template, csp string, v any) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout.html", v); err != nil {
		s.logf("keisi-hub: template: %v", err)
		w.Header().Set("Content-Security-Policy", cspNone)
		http.Error(w, "internal error", 500)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// textError is a text page with a fixed message.
func (s *Server) textError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.renderText(w, status, pageError, errorView{Status: status, Message: msg})
}

// ---- static files -------------------------------------------------------------

var staticTypes = map[string]string{
	".css":  "text/css; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".svg":  "image/svg+xml",
	".json": "application/json",
}

func (s *Server) getStatic(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
		http.NotFound(w, r)
		return
	}
	if name == "icon-192.png" || name == "icon-512.png" {
		size := 192
		if name == "icon-512.png" {
			size = 512
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(iconPNG(size))
		return
	}
	b, err := assets.ReadFile("static/" + name)
	ct := ""
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		ct = staticTypes[name[i:]]
	}
	if err != nil || ct == "" || name == "sw.js" || name == "manifest.json" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Write(b)
}

func (s *Server) getServiceWorker(w http.ResponseWriter, r *http.Request) {
	b, _ := assets.ReadFile("static/sw.js")
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(b)
}

func (s *Server) getManifest(w http.ResponseWriter, r *http.Request) {
	b, _ := assets.ReadFile("static/manifest.json")
	w.Header().Set("Content-Type", "application/manifest+json")
	w.Write(b)
}

func (s *Server) getTouchIcon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Write(iconPNG(180))
}
