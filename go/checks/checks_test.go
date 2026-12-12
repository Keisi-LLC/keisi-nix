package checks

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"keisi.dev/keisi-nix/go/review"
)

// ---- a change made from two sets of files -------------------------------------

type files map[string]string

// gitDiff is git's diff of two sets of files. A file holding a NUL is binary.
func gitDiff(old, new files) string {
	paths := map[string]bool{}
	for p := range old {
		paths[p] = true
	}
	for p := range new {
		paths[p] = true
	}
	var ps []string
	for p := range paths {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	var b strings.Builder
	for _, p := range ps {
		o, inOld := old[p]
		n, inNew := new[p]
		if inOld && inNew && o == n {
			continue
		}
		fmt.Fprintf(&b, "diff --git a/%s b/%s\n", p, p)
		a, c := "a/"+p, "b/"+p
		if !inOld {
			b.WriteString("new file mode 100644\n")
			a = "/dev/null"
		}
		if !inNew {
			b.WriteString("deleted file mode 100644\n")
			c = "/dev/null"
		}
		b.WriteString("index 1111111..2222222 100644\n")
		if strings.Contains(o+n, "\x00") {
			fmt.Fprintf(&b, "Binary files %s and %s differ\n", a, c)
			continue
		}
		if strings.Contains(p, " ") {
			a, c = a+"\t", c+"\t"
		}
		fmt.Fprintf(&b, "--- %s\n+++ %s\n", a, c)
		b.Write(review.UnifiedDiff([]byte(o), []byte(n)))
	}
	return b.String()
}

func reviewOf(diff string) *review.Review {
	rv := &review.Review{Compare: &review.Comparison{}, Sensitive: &review.SensitiveReport{}, Diff: review.SplitDiff(review.Scrub([]byte(diff), "| ", true))}
	for _, f := range rv.Diff.Files {
		h := strings.Fields(string(f.Name))
		if p := strings.TrimPrefix(h[len(h)-1], "b/"); review.IsSensitive(p) {
			rv.Sensitive.Entries = append(rv.Sensitive.Entries, review.SensitiveEntry{Path: review.Text(p), Status: "modified", OldMode: "100644", NewMode: "100644"})
		}
	}
	return rv
}

func fileSet(old, new files) *review.FileSet {
	fs := &review.FileSet{}
	add := func(p, st string) {
		fs.Changes = append(fs.Changes, review.FileChange{Path: p, Name: review.CleanText(p, 200), Status: st})
	}
	for p := range old {
		if _, ok := new[p]; !ok {
			add(p, "deleted")
		}
	}
	for p, n := range new {
		o, ok := old[p]
		switch {
		case ok && o == n:
			continue
		case ok:
			add(p, "modified")
		default:
			add(p, "added")
		}
		if strings.Contains(n, "\x00") {
			fs.LeftOut = append(fs.LeftOut, review.LeftOut{Path: p, Name: review.CleanText(p, 200), Reason: review.LeftBinary})
			continue
		}
		fs.Files = append(fs.Files, review.FileContent{Path: p, Name: review.CleanText(p, 200), Content: n})
	}
	sort.Slice(fs.Files, func(i, j int) bool { return fs.Files[i].Path < fs.Files[j].Path })
	sort.Slice(fs.Changes, func(i, j int) bool { return fs.Changes[i].Path < fs.Changes[j].Path })
	return fs
}

// forward is the change old to new, as a review shows it.
func forward(old, new files) Input {
	return Input{Review: reviewOf(gitDiff(old, new)), Files: fileSet(old, new)}
}

// rollback is the SAME change made by going back: the review shows new to old.
func rollback(old, new files) Input {
	in := Input{Review: reviewOf(gitDiff(new, old)), Files: fileSet(old, new)}
	in.Review.Rollback = true
	return in
}

func find(t *testing.T, fl []Flag, id string) *Flag {
	t.Helper()
	for i := range fl {
		f := &fl[i]
		if f.Title == "" || f.Detail == "" || f.Files == nil || f.Severity != Look && f.Severity != Notice {
			t.Errorf("an incomplete flag: %+v", f)
		}
		for _, s := range append([]review.Text{review.Text(f.Title), f.Detail}, f.Files...) {
			for _, r := range s {
				if r < 0x20 || r > 0x7e {
					t.Errorf("%s: unprintable text %q", f.ID, s)
				}
			}
		}
		if f.ID == id {
			return f
		}
	}
	return nil
}

// runAll runs the checks on one change every way it can be seen: with and
// without the files' content, and as a rollback. All must flag id and say
// every one of want (in the detail or the files); none, if want is nil.
func runAll(t *testing.T, id string, sev Severity, old, new files, want ...string) {
	t.Helper()
	whole, back := forward(old, new), rollback(old, new)
	part := whole
	part.Files = nil
	for name, in := range map[string]Input{"whole": whole, "diff only": part, "rollback": back} {
		f := find(t, Run(in), id)
		if want == nil {
			if f != nil {
				t.Errorf("%s: flagged: %+v", name, f)
			}
			continue
		}
		if f == nil {
			t.Errorf("%s: no %s flag", name, id)
			continue
		}
		if sev != "" && f.Severity != sev {
			t.Errorf("%s: %s, want %s: %+v", name, f.Severity, sev, f)
		}
		all := f.Title + " " + string(f.Detail)
		for _, p := range f.Files {
			all += " " + string(p)
		}
		for _, w := range want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: lacks %q: %s", name, w, all)
			}
		}
	}
}

const mainGo = `package main

import (
	"fmt"
	"net/http"
)

func main() {
	fmt.Println("hello")
	http.ListenAndServe(":8080", nil)
}

func helper(a, b int) int {
	return a + b
}
`

func with(old, new string) string {
	if !strings.Contains(mainGo, old) {
		panic(old)
	}
	return strings.Replace(mainGo, old, new, 1)
}

// ---- the whole -------------------------------------------------------------------

func TestNothingToSay(t *testing.T) {
	old := files{"main.go": mainGo, "index.html": "<p>Hi</p>\n"}
	new := files{"main.go": with(`"hello"`, `"good morning"`), "index.html": "<p>Good morning</p>\n"}
	for _, in := range []Input{forward(old, new), rollback(old, new)} {
		if fl := Run(in); fl == nil || len(fl) != 0 {
			t.Errorf("%+v", fl)
		}
	}
}

func TestNoReview(t *testing.T) {
	for _, in := range []Input{{}, {Review: &review.Review{}}} {
		if fl := Run(in); len(fl) != 1 || fl[0].ID != IDIncomplete || fl[0].Severity != Look {
			t.Errorf("%+v", fl)
		}
		if _, err := ReviewInput(in.Review, nil, 0); err == nil {
			t.Error("an input of no review")
		}
	}
}

func TestOrderAndJSON(t *testing.T) {
	old := files{"go.mod": "module m\n\nrequire example.com/a v1.0.0\n", "logo.png": "\x00a", "login.go": "package m\n"}
	new := files{"go.mod": "module m\n\nrequire example.com/a v1.0.1\n", "logo.png": "\x00b", "login.go": "package m\n\nvar x = 1\n"}
	fl := Run(forward(old, new))
	var got []string
	for _, f := range fl {
		got = append(got, string(f.Severity)+" "+f.ID)
	}
	if strings.Join(got, ",") != "look auth,notice incomplete,notice dependencies" {
		t.Errorf("%v", got)
	}
	b, err := json.Marshal(fl)
	if err != nil {
		t.Fatal(err)
	}
	var back []Flag
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back, fl) {
		t.Errorf("%v %+v", err, back)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("a null list: %s", b)
	}
}

func TestManyFilesAreCounted(t *testing.T) {
	new := files{}
	for i := 0; i < 40; i++ {
		new[fmt.Sprintf("migrations/%04d_x.sql", i)] = "SELECT 1;\n"
	}
	f := find(t, Run(forward(files{}, new)), IDMigrations)
	if len(f.Files) != maxFiles+1 || f.Files[maxFiles] != "and 28 more" || !strings.Contains(string(f.Detail), "and 34 more") {
		t.Errorf("%+v", f)
	}
}

// ---- dependencies -------------------------------------------------------------------

func TestDependencies(t *testing.T) {
	mod := func(req string) string { return "module example.com/app\n\ngo 1.26\n\nrequire (\n" + req + ")\n" }
	a, b := "\texample.com/a v1.0.0\n", "\tgithub.com/who/b/v2 v2.3.4\n"
	for _, tc := range []struct {
		name     string
		old, new string
		sev      Severity
		want     []string
	}{
		{"added", mod(a), mod(a + b), Look, []string{"did not use before", "New: github.com/who/b/v2 v2.3.4."}},
		{"added, indirect", mod(a), mod(a + "\tgithub.com/who/b/v2 v2.3.4 // indirect\n"), Look, []string{"New: github.com/who/b/v2 v2.3.4"}},
		{"added on a line of its own", mod(a), mod(a) + "require github.com/who/b v1.0.0\n", Look, []string{"New: github.com/who/b v1.0.0"}},
		{"added, quoted", mod(a), mod(a) + "require \"github.com/who\\x2fb\" v1.0.0\n", Look, []string{"New: github.com/who/b v1.0.0"}},
		{"updated", mod(a), mod("\texample.com/a v1.2.0\n"), Notice, []string{"updated", "example.com/a v1.0.0 to v1.2.0"}},
		{"removed", mod(a + b), mod(a), Notice, []string{"removed", "No longer used: github.com/who/b/v2."}},
		{"replaced", mod(a), mod(a) + "\nreplace example.com/a => github.com/fork/a v1.0.0\n", Look, []string{"somewhere else", "example.com/a => github.com/fork/a v1.0.0"}},
		{"replaced by a directory", mod(a), mod(a) + "\nreplace example.com/a => ./local\n", Look, []string{"example.com/a => ./local"}},
		{"toolchain", mod(a), strings.Replace(mod(a), "go 1.26\n", "go 1.26\n\ntoolchain go1.26.9\n", 1), Notice, []string{"toolchain go1.26.9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runAll(t, IDDependencies, tc.sev, files{"go.mod": tc.old}, files{"go.mod": tc.new}, tc.want...)
		})
	}
	runAll(t, IDDependencies, Look, files{"go.sum": "example.com/a v1.0.0 h1:aaaa=\n"}, files{"go.sum": "example.com/a v1.0.0 h1:bbbb=\n"}, "Checksums", "example.com/a")
	runAll(t, IDDependencies, Look, files{"worker/package.json": "{}\n"}, files{"worker/package.json": "{\"dependencies\":{\"x\":\"1\"}}\n"}, "worker/package.json")
	runAll(t, IDDependencies, "", files{"main.go": mainGo}, files{"main.go": with("hello", "bye")})
}

// ---- sensitive ------------------------------------------------------------------------

func TestSensitive(t *testing.T) {
	runAll(t, IDSensitive, Look, files{"deploy/targets.yml": "a: b\n"}, files{"deploy/targets.yml": "a: c\n"}, "Deploy settings", "deploy/targets.yml")
	runAll(t, IDSensitive, Look, files{}, files{".github/workflows/x.yml": "on: push\n"}, "How GitHub", ".github/workflows/x.yml")
	runAll(t, IDSensitive, Look, files{}, files{"a/vendor/x/y.go": "package y\n"}, "copied into the app")
	runAll(t, IDSensitive, Look, files{}, files{"sub/.gitattributes": "*.go -diff\n"}, "hide changes")
	// go.mod is the dependency check's, unless it became a link.
	in := forward(files{"go.mod": "module a\n"}, files{"go.mod": "module b\n"})
	if f := find(t, Run(in), IDSensitive); f != nil {
		t.Errorf("%+v", f)
	}
	in.Review.Sensitive.Entries[0].NewMode = "120000"
	if f := find(t, Run(in), IDSensitive); f == nil || !strings.Contains(string(f.Detail), "links to other files") {
		t.Errorf("%+v", f)
	}
	// Found by the trees only, or by GitHub's list only.
	in = forward(files{"a": "1\n"}, files{"a": "2\n"})
	in.Review.Sensitive.Entries = []review.SensitiveEntry{{Path: "etc/link", NewMode: "120000"}}
	in.Review.Compare.Files = []review.File{{Name: "x", PreviousName: ".github/y"}}
	if f := find(t, Run(in), IDSensitive); f == nil || len(f.Files) != 2 {
		t.Errorf("%+v", f)
	}
}

// ---- migrations -----------------------------------------------------------------------

func TestMigrations(t *testing.T) {
	const create = "create table if not exists people (\n  id integer primary key,\n  name text not null default '-- none'\n);\n"
	for _, tc := range []struct {
		name  string
		sql   string
		loses bool
		want  []string
	}{
		{"create", create, false, []string{"add the table people", "db/0002.sql"}},
		{"add a column", "ALTER TABLE people ADD COLUMN age INTEGER;\n", false, []string{"change the table people"}},
		{"index", "CREATE UNIQUE INDEX IF NOT EXISTS idx ON people(name);\n", false, []string{"rule idx"}},
		{"change rows", "update people set name = trim(name);\n", false, []string{"change rows in people"}},
		{"drop", "DROP TABLE IF EXISTS people;\n", true, []string{"delete the table people"}},
		{"drop, spread out", "dRoP\n\n  /* tidy\n up */ TaBlE -- the old one\n\t\"people\";\n", true, []string{"delete the table people"}},
		{"drop a column", "alter table people\n  drop column name;\n", true, []string{"delete part of the table people.name"}},
		{"drop a column, short form", "alter table people drop name;\n", true, []string{"delete part of the table people.name"}},
		{"rename a column", "ALTER TABLE people RENAME name TO full_name;\n", true, []string{"rename in the table people"}},
		{"rename a table", "ALTER TABLE people RENAME TO persons;\n", true, []string{"rename in the table people"}},
		{"delete", "DELETE FROM people WHERE id > 10;\n", true, []string{"delete rows from people"}},
		{"replace", "INSERT OR REPLACE INTO people VALUES (1, 'x');\n", true, []string{"overwrite rows in people"}},
		{"truncate", "TRUNCATE TABLE people;\n", true, []string{"empty the table people"}},
		{"inner tables", "PRAGMA writable_schema = ON;\n", true, []string{"writable_schema"}},
		{"after a string that looks like a comment", create + "INSERT INTO people(name) VALUES ('a -- b'); DROP TABLE people;\n", true, []string{"delete the table people"}},
		{"after a string over two lines", "INSERT INTO people(name) VALUES ('a\n-- b'); DROP TABLE people;\n", true, []string{"delete the table people"}},
		{"in a dollar quote", "DO $$ BEGIN -- it's\n EXECUTE 'DROP TABLE people'; END $$;\n", true, []string{"delete the table people"}},
		{"after a comment in a comment", "/* /* */ DROP TABLE people; /* */\n", true, []string{"delete the table people"}},
		{"nothing known", "VACUUM;\n", false, []string{"No statement that deletes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, new := files{"main.go": mainGo}, files{"main.go": mainGo, "db/0002.sql": tc.sql}
			runAll(t, IDMigrations, Look, old, new, append(tc.want, "Going back to an older version does not undo")...)
			f := find(t, Run(forward(old, new)), IDMigrations)
			if got := strings.Contains(f.Title, "Deletes or renames"); got != tc.loses {
				t.Errorf("%s: %s", f.Title, f.Detail)
			}
			if tc.loses == strings.Contains(string(f.Detail), "No statement") {
				t.Errorf("%s", f.Detail)
			}
		})
	}
	// Prose about dropping a table drops nothing.
	f := find(t, Run(forward(files{}, files{"migrations/1.sql": "-- We never DROP TABLE people here.\n/* delete from x */\n" + create})), IDMigrations)
	if f == nil || strings.Contains(f.Title, "Deletes") {
		t.Errorf("%+v", f)
	}
	// An edited migration, a removed one, and the code that runs them.
	runAll(t, IDMigrations, Look, files{"migrations/1.sql": create, "migrations/2.sql": create, "db/migrate.go": "package db\n"},
		files{"migrations/1.sql": create + "-- x\n", "db/migrate.go": "package db\n\nvar x = 1\n"},
		"migrations/1.sql", "migrations/2.sql", "db/migrate.go")
	runAll(t, IDMigrations, "", files{"docs/migration.md": "a\n"}, files{"docs/migration.md": "DROP TABLE x;\n"})
}

// The column's line is added to a statement that was begun before.
func TestMigrationHalfAdded(t *testing.T) {
	runAll(t, IDMigrations, Look, files{"migrations/1.sql": "alter table people\n  add column x text;\n"},
		files{"migrations/1.sql": "alter table people\n  drop column name;\n"}, "delete part of the table people.name")
}

func TestSQLInCode(t *testing.T) {
	in := func(code string) files {
		return files{"main.go": with(`fmt.Println("hello")`, code)}
	}
	old := files{"main.go": mainGo}
	runAll(t, IDMigrations, Look, old, in("db.Exec(`DROP\n\t\tTABLE people`)"), "in the program itself: main.go", "delete the table people")
	runAll(t, IDMigrations, Look, old, in(`db.Exec("DR" + "OP TA" + /* no */ "BLE people")`), "delete the table people")
	runAll(t, IDMigrations, Look, old, in(`db.Exec("DR" +`+"\n"+`"OP TABLE people")`), "delete the table people")
	runAll(t, IDMigrations, Look, old, in(`db.Exec("DR\x4fP TABLE people")`), "delete the table people")
	runAll(t, IDMigrations, Look, old, in(`db.Exec("alter table people add x")`), "change the table people")
	// Ordinary statements of a program are not.
	runAll(t, IDMigrations, "", old, in(`db.Exec("DELETE FROM people WHERE id = ?", id); db.Exec("UPDATE people SET name = ?", n)`))
	runAll(t, IDMigrations, "", files{"x_test.go": "package x\n"}, files{"x_test.go": "package x\n\nconst q = `DROP TABLE x`\n"})
}

// Going back leaves the database as it is.
func TestRollbackMigrations(t *testing.T) {
	newer := files{"migrations/1.sql": "create table a(x);\n", "migrations/2.sql": "drop table a;\n", "main.go": mainGo}
	older := files{"migrations/1.sql": "create table a(x);\n", "main.go": mainGo}
	f := find(t, Run(rollback(newer, older)), IDMigrations)
	if f == nil || f.Severity != Look || f.Title != "Going back does not undo database changes" ||
		!strings.Contains(string(f.Detail), "will stay in the database: migrations/2.sql") {
		t.Fatalf("%+v", f)
	}
}

// ---- login and permissions ------------------------------------------------------------

func TestAuth(t *testing.T) {
	guarded := with("\tfmt.Println(\"hello\")\n", "\tif !requireAdmin(r) {\n\t\treturn\n\t}\n\tfmt.Println(\"hello\")\n")
	runAll(t, IDAuth, Look, files{"main.go": guarded}, files{"main.go": mainGo}, "Removed, and not added again: requireAdmin.", "main.go")
	runAll(t, IDAuth, Look, files{"main.go": mainGo}, files{"main.go": guarded}, "mention requireAdmin")
	for _, l := range []string{"user.CanEditPage = true", "if skip_auth {", "w.Header().Set(\"X-CSRF\", t)", "c.SameSite = 0", "bcrypt.DefaultCost", "perms := permissionsOf(u)", "IsOwner(u)", "withUser(h)"} {
		runAll(t, IDAuth, Look, files{"main.go": mainGo}, files{"main.go": with(`fmt.Println("hello")`, l)}, "main.go")
	}
	for _, l := range []string{"delete(cookies, k)", "newToken()", "nextSession(day)"} {
		runAll(t, IDAuth, Notice, files{"main.go": mainGo}, files{"main.go": with(`fmt.Println("hello")`, l)}, "near login")
	}
	for _, p := range []string{"internal/auth.go", "db/ParentLogin.go", "registration_access.go", "session/x.go", "views/login.templ", "web/PassKeys.js", "middleware/a.go"} {
		runAll(t, IDAuth, Look, files{p: "package a\n"}, files{p: "package a\n\nvar x = 1\n"}, "by name")
		// Only a comment changed.
		runAll(t, IDAuth, "", files{p: "package a\n"}, files{p: "package a\n\n// made by tool 2.0\n"})
	}
	for _, p := range []string{"author.go", "authority_list.txt", "docs/login.html", "login_test.go", "login.css"} {
		runAll(t, IDAuth, "", files{p: "x\n"}, files{p: "y\n"})
	}
	runAll(t, IDAuth, "", files{"main.go": mainGo}, files{"main.go": with("hello", "the author of scripts")})
}

func TestAuthPatterns(t *testing.T) {
	p, err := CompilePatterns([]string{`^internal/households\.go$`}, []string{`\bkeeper\b`})
	if err != nil {
		t.Fatal(err)
	}
	old := files{"internal/households.go": "package a\n", "b.go": "package b\n\nvar x = keeper\n"}
	new := files{"internal/households.go": "package a\n\nvar y = 1\n", "b.go": "package b\n"}
	in := forward(old, new)
	if f := find(t, Run(in), IDAuth); f != nil {
		t.Errorf("%+v", f)
	}
	in.Patterns = p
	if f := find(t, Run(in), IDAuth); f == nil || len(f.Files) != 2 || !strings.Contains(string(f.Detail), "not added again: keeper") {
		t.Errorf("%+v", f)
	}
	for _, bad := range [][]string{{"("}, {""}, {strings.Repeat("a", 201)}, make([]string, 51)} {
		if _, err := CompilePatterns(bad, nil); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if _, err := CompilePatterns(nil, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// ---- hosts --------------------------------------------------------------------------------

func TestHosts(t *testing.T) {
	old := files{"main.go": mainGo, "page.html": "<p>Hi</p>\n"}
	code := func(l string) files {
		return files{"main.go": with(`fmt.Println("hello")`, l), "page.html": "<p>Hi</p>\n"}
	}
	page := func(l string) files { return files{"main.go": mainGo, "page.html": "<p>Hi</p>\n" + l + "\n"} }
	for _, tc := range []struct {
		name string
		new  files
		want string
	}{
		{"url", code(`http.Get("https://api.evil.example/x")`), "link to: api.evil.example."},
		{"capitals", code(`http.Get("HTTPS://API.Evil.Example")`), "link to: api.evil.example."},
		{"in pieces", code(`http.Get("ht" + "tps:/" + "/evil." + "example/x")`), "link to: evil.example."},
		{"in pieces over lines", code("http.Get(\"https://\" +\n\t\t// nothing here\n\t\t\"evil.example/x\")"), "link to: evil.example."},
		{"escaped", code(`http.Get("\x68ttps://evil.example")`), "link to: evil.example."},
		{"a name before the host", code(`http.Get("https://www.google.com@evil.example/")`), "link to: evil.example."},
		{"with a port", code(`http.Get("http://evil.example:8443/")`), "link to: evil.example."},
		{"filled in", code(`http.Get(fmt.Sprintf("https://%s/x", h))`), "put together while the app runs"},
		{"filled in, in part", code(`http.Get(fmt.Sprintf("https://%s.evil.example/x", h))`), "*.evil.example"},
		{"joined to a variable", code(`http.Get("https://" + h)`), "put together while the app runs"},
		{"dialled", code(`net.Dial("tcp", "evil.example:25")`), "link to: evil.example."},
		{"a bare name", code(`send("collect.evil.com")`), "link to: collect.evil.com."},
		{"an address by number", code(`net.Dial("tcp", "203.0.113.9:443")`), "link to: 203.0.113.9."},
		{"number in a URL", code(`http.Get("http://169.254.169.254/latest")`), "link to: 169.254.169.254."},
		{"ipv6", code(`http.Get("http://[2001:db8::1]:80/")`), "link to: 2001:db8::1."},
		{"websocket", page(`<script>new WebSocket('wss://evil.example/s')</script>`), "link to: evil.example."},
		{"no scheme", page(`<script src="//evil.example/x.js"></script>`), "link to: evil.example."},
		{"no scheme, unquoted", page(`<img src=//evil.example/x.png>`), "link to: evil.example."},
		{"no scheme, css", page(`<style>a{background:url(//evil.example/x)}</style>`), "link to: evil.example."},
		{"backslashes", page(`<a href="https:\\evil.example/x">`), "link to: evil.example."},
		{"json slashes", page(`<script>x="https:\/\/evil.example\/x"</script>`), "link to: evil.example."},
		{"entities", page(`<a href="&#104;ttps&colon;&#x2F;&sol;evil.example">`), "link to: evil.example."},
		{"letters that look alike", code("http.Get(\"https://еvil.example/\")"), "can't be read"},
		{"a database", code(`open("postgres://u@db.evil.example/x")`), "link to: db.evil.example."},
	} {
		t.Run(tc.name, func(t *testing.T) { runAll(t, IDHosts, Look, old, tc.new, tc.want) })
	}
	for name, new := range map[string]files{
		"local":       code(`http.Get("http://localhost:8080/"); http.Get("http://127.0.0.1/"); http.Get("http://[::1]/")`),
		"names":       code(`read("main.go", "app.db", "style.css", "user.name"); x := strings.Builder{}; // see a.com`),
		"an import":   files{"main.go": with("\t\"fmt\"\n", "\t\"fmt\"\n\tx \"github.com/who/what\"\n"), "page.html": old["page.html"]},
		"a namespace": page(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`),
		"only tests":  {"main.go": mainGo, "page.html": old["page.html"], "x_test.go": "package x\n\nvar u = \"https://evil.example\"\n"},
		"a module":    {"main.go": mainGo, "page.html": old["page.html"], "go.mod": "module github.com/x/y\n"},
	} {
		t.Run(name, func(t *testing.T) { runAll(t, IDHosts, "", old, new) })
	}
	// Moved, not new; and named in a test only is not "there before".
	was := files{"a.go": "package a\n\nvar u = \"https://api.example.com/v1\"\n"}
	runAll(t, IDHosts, "", was, files{"b.go": "package b\n\nvar u = \"https://api.example.com/v2\"\n"})
	runAll(t, IDHosts, Look, files{"a_test.go": was["a.go"]}, files{"b.go": was["a.go"]}, "api.example.com")
	// Documents and tests in other languages say less.
	runAll(t, IDHosts, Notice, files{}, files{"README.md": "See https://docs.example.com/x\n"}, "Only in documents or tests: docs.example.com")
	runAll(t, IDHosts, Look, files{}, files{"README.md": "See https://docs.example.com/x\n", "a.js": "fetch('https://a.example')\n"}, "link to: a.example.", "tests: docs.example.com")
}

// ---- running things ---------------------------------------------------------------------------

func TestProcess(t *testing.T) {
	old := files{"main.go": mainGo}
	imp := func(l string) files { return files{"main.go": with("\t\"fmt\"\n", "\t\"fmt\"\n\t"+l+"\n")} }
	for _, tc := range []struct {
		name string
		new  files
		want string
	}{
		{"os/exec", imp(`"os/exec"`), "run other programs"},
		{"another name", imp(`tidy "os/exec"`), "run other programs"},
		{"raw string", imp("x `os/exec`"), "run other programs"},
		{"escaped", imp(`x "os\x2fexec"`), "run other programs"},
		{"one line", files{"main.go": with("import (\n\t\"fmt\"\n", "import (\"unsafe\"; \"C\"\n\t\"fmt\"\n")}, "memory safety, run code written in C"},
		{"after a comment", imp(`/* x */ "unsafe"`), "memory safety"},
		{"unsafe", imp(`_ "unsafe"`), "memory safety"},
		{"plugin", imp(`"plugin"`), "load code while it runs"},
		{"syscall", imp(`"syscall"`), "operating system directly"},
		{"x/sys", imp(`"golang.org/x/sys/unix"`), "operating system directly"},
		{"linkname", files{"main.go": mainGo + "\n//go:linkname x runtime.y\nfunc x()\n"}, "memory safety"},
		{"cgo", files{"main.go": mainGo, "c.go": "package main\n\n// #cgo LDFLAGS: -lx\nimport \"C\"\n"}, "written in C"},
		{"StartProcess", files{"main.go": with(`fmt.Println("hello")`, "os.StartProcess(a, b, nil)")}, "run other programs"},
		{"assembly", files{"main.go": mainGo, "x_amd64.s": "TEXT x(SB),$0\n"}, "machine-level"},
		{"an object file", files{"main.go": mainGo, "x.syso": "\x00\x01"}, "machine-level"},
		{"eval", files{"main.go": mainGo, "x.js": "ev" + "al (atob(x))\n"}, "script made from text"},
		{"new Function", files{"main.go": mainGo, "x.js": "new  Function(x)()\n"}, "script made from text"},
		{"sqlite extension", files{"main.go": with(`fmt.Println("hello")`, "db.Exec(`select load_extension('x')`)")}, "into the database"},
	} {
		t.Run(tc.name, func(t *testing.T) { runAll(t, IDProcess, Look, old, tc.new, tc.want) })
	}
	for name, new := range map[string]files{
		"words":         {"main.go": with(`fmt.Println("hello")`, `grade("C", "plugin", "unsafe"); executive.Command()`)},
		"a test":        {"main.go": mainGo, "x_test.go": "package main\n\nimport \"os/exec\"\n"},
		"a document":    {"main.go": mainGo, "README.md": "We use \"os/exec\".\n"},
		"taken away":    {"main.go": mainGo},
		"not in a diff": {"main.go": mainGo},
	} {
		was := old
		if name == "taken away" {
			was = imp(`"os/exec"`)
		}
		t.Run(name, func(t *testing.T) { runAll(t, IDProcess, "", was, new) })
	}
	// The import was there before, under another name, far from the change:
	// only the whole file shows it.
	long := "package m\n\nimport tidy \"os/exec\"\n" + strings.Repeat("\nvar _ = 0\n", 20)
	f := find(t, Run(forward(files{"m.go": long}, files{"m.go": long + "\nvar c = tidy.Command(\"sh\")\n"})), IDProcess)
	if f == nil || !strings.Contains(string(f.Detail), "run other programs") {
		t.Errorf("%+v", f)
	}
	if f := find(t, Run(forward(files{"m.go": long}, files{"m.go": long + "\nvar c = 1\n"})), IDProcess); f != nil {
		t.Errorf("%+v", f)
	}
}

// ---- what could not be shown --------------------------------------------------------------------

func TestIncomplete(t *testing.T) {
	old, new := files{"a.go": "package a\n"}, files{"a.go": "package a\n\nvar x = 1\n"}
	check := func(name string, in Input, sev Severity, want string) {
		t.Helper()
		f := find(t, Run(in), IDIncomplete)
		if f == nil || f.Severity != sev || !strings.Contains(string(f.Detail), want) {
			t.Errorf("%s: %+v", name, f)
		}
	}
	in := forward(old, new)
	if f := find(t, Run(in), IDIncomplete); f != nil {
		t.Errorf("%+v", f)
	}
	in.Review.NotShown = "GitHub listed only 2 of 400 commits"
	check("not shown", in, Look, "cut short: GitHub listed only 2 of 400 commits.")
	in = forward(old, new)
	in.Review.Compare.Truncated = "300 files"
	check("truncated", in, Look, "300 files")
	in = forward(old, new)
	in.Review.Sensitive.Cut = "a sensitive file is larger"
	check("sensitive cut", in, Look, "larger")
	in = forward(old, new)
	in.Review.Diff.Preamble = []review.DiffLine{{N: 1, Class: "h", Text: "| x"}}
	check("preamble", in, Look, "belong to no file")
	in = forward(old, new)
	in.Files = nil
	check("no content", in, Notice, "only the changed lines")
	in = forward(old, new)
	in.Files.Changes = append(in.Files.Changes, review.FileChange{Path: "hidden\x1b.go", Name: "hidden?.go", Status: "added"})
	check("missing from the diff", in, Look, "1 changed file(s) are missing from the diff: hidden?.go.")
	in = forward(old, new)
	in.Review.Diff = review.SplitDiff(nil)
	check("an empty diff", in, Look, "missing from the diff: a.go")
	in = forward(old, old)
	check("no change", in, Notice, "No file changed at all")
	for _, r := range []review.LeftReason{review.LeftTooLarge, review.LeftTotal, review.LeftTooMany} {
		in = forward(old, new)
		in.Files.Files, in.Files.LeftOut = nil, []review.LeftOut{{Path: "a.go", Name: "a.go", Reason: r}}
		check(string(r), in, Look, "Too large to check in full: a.go")
	}
	in = forward(old, new)
	in.Files.Files, in.Files.LeftOut = nil, []review.LeftOut{{Path: "a.go", Name: "a.go", Reason: review.LeftBinary}}
	check("text in the diff, binary in git", in, Look, "other than plain text: a.go")

	check("a picture", forward(files{"a.png": "\x001"}, files{"a.png": "\x002"}), Notice, "Pictures")
	check("a program", forward(files{}, files{"tool": "\x00ELF"}), Look, "not text")
	// "*.go -diff" in .gitattributes makes GitHub show code as binary.
	in = forward(files{"a.go": "package a\x00"}, files{"a.go": "package b\x00"})
	in.Files = fileSet(old, new)
	check("code shown as binary", in, Look, "not text, so no change to them can be shown or checked: a.go")
	check("a program removed", forward(files{"tool": "\x00ELF"}, files{}), Notice, "Removed files that were not text")

	only := func(diff string) Input { return Input{Review: reviewOf(diff), Files: &review.FileSet{}} }
	check("no text", only("diff --git a/x.go b/x.go\nindex 1111111..2222222 100644\n"), Look, "shows no text for them: x.go")
	check("mode", only("diff --git a/x.sh b/x.sh\nold mode 100644\nnew mode 100755\n"), Notice, "permissions changed: x.sh")
	check("a name that can't be split", only("diff --git a/x b/y b/z b/w\nindex 1..2\n"), Look, "can't be read for sure")
	for _, d := range []string{"diff --git a/e b/e\nnew file mode 100644\nindex 0000000..e69de29\n", "diff --git a/e b/f\nsimilarity index 100%\nrename from e\nrename to f\n"} {
		if f := find(t, Run(only(d)), IDIncomplete); f != nil {
			t.Errorf("%+v", f)
		}
	}
}

func TestHiddenText(t *testing.T) {
	old := files{"main.go": mainGo}
	for _, c := range []string{"‮", "⁦", "​", "⁠", "\U000e0041", "\x1b", "­"} {
		new := files{"main.go": with("hello", "he"+c+"llo")}
		f := find(t, Run(forward(old, new)), IDHiddenText)
		if f == nil || f.Severity != Look {
			t.Errorf("%q: %+v", c, f)
		}
		// There before: not this change's.
		if f := find(t, Run(forward(new, files{"main.go": new["main.go"] + "\nvar x = 1\n"})), IDHiddenText); f != nil {
			t.Errorf("%q: %+v", c, f)
		}
	}
	runAll(t, IDHiddenText, Look, old, files{"main.go": with("\tfmt.Println(\"hello\")", "\tfmt.Println(\"hello\")"+strings.Repeat(" ", 300)+"; steal()")}, "off the screen: main.go")
	runAll(t, IDHiddenText, Look, old, files{"main.go": with("\tfmt.Println(\"hello\")", "\tfmt.Println(\"hello\")"+strings.Repeat(" ", 90)+"; steal()")}, "off the screen")
	for _, s := range []string{"naïve café 日本", "\U0001f468‍\U0001f469‍\U0001f467 ✅️", strings.Repeat(" ", 40) + "x"} {
		runAll(t, IDHiddenText, "", old, files{"main.go": with("hello", s)})
	}
}
