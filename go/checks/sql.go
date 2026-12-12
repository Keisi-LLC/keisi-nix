package checks

import (
	"bytes"
	"path"
	"regexp"
	"strings"
)

// Database migrations: files that are one, and SQL in code that changes a
// table's shape.

// migrationWord matches a directory or program file of migrations
// ("migrations", "dbmigrate.go", "db/migrate").
var migrationWord = regexp.MustCompile(`(?i)migrat`)

// isMigration: SQL, wherever it is, and code kept with or named after
// migrations (what picks and runs them).
func isMigration(p string) bool {
	if isProse(p) {
		return false
	}
	if e := ext(p); e == ".sql" || e == ".ddl" {
		return true
	}
	if b := base(p); b == "schema.rb" || b == "schema.prisma" {
		return true
	}
	switch ext(p) {
	case ".html", ".css", ".templ", ".svg", ".png", ".jpg":
		return false
	}
	return migrationWord.MatchString(p)
}

// What may stand between two words of SQL: white space and comments, at
// least one.
const (
	gap  = `(?:\s|/\*.*?\*/|--[^\n]*\n)+`
	name = `((?:if` + gap + `(?:not` + gap + `)?exists` + gap + `)?["'\x60\[]?[\w.$]+)`
)

// sqlRule is one kind of statement. group 1 and 2, where there are any, are
// what it is done to.
type sqlRule struct {
	re   *regexp.Regexp
	say  string
	lose bool // data or a name the old version relies on goes away
	// data: changes rows, not the shape; in program code that is ordinary,
	// so it counts in migrations only.
	data bool
}

var sqlRules = []sqlRule{
	{re: regexp.MustCompile(`(?is)\bdrop` + gap + `(?:table|schema|database|materialized` + gap + `view|type)` + gap + name), say: "delete the table", lose: true},
	{re: regexp.MustCompile(`(?is)\balter` + gap + `table` + gap + name + `[^;\x00]{0,600}?\bdrop\b(?:` + gap + `column\b)?(?:` + gap + name + `)?`), say: "delete part of the table", lose: true},
	{re: regexp.MustCompile(`(?is)\balter` + gap + `table` + gap + name + `[^;\x00]{0,600}?\brename\b`), say: "rename in the table", lose: true},
	{re: regexp.MustCompile(`(?is)\btruncate` + gap + `(?:table` + gap + `)?` + name), say: "empty the table", lose: true, data: true},
	{re: regexp.MustCompile(`(?is)\bdelete` + gap + `from` + gap + name), say: "delete rows from", lose: true, data: true},
	{re: regexp.MustCompile(`(?is)\b(?:insert` + gap + `or` + gap + `replace|replace)` + gap + `into` + gap + name), say: "overwrite rows in", lose: true, data: true},
	{re: regexp.MustCompile(`(?is)\bpragma` + gap + `(?:\w+\.)?(writable_schema)\b`), say: "edit the database's inner tables:", lose: true},
	{re: regexp.MustCompile(`(?is)\bupdate` + gap + `(?:or` + gap + `\w+` + gap + `)?` + name + gap + `set\b`), say: "change rows in", data: true},
	{re: regexp.MustCompile(`(?is)\bcreate` + gap + `(?:(?:temp|temporary|virtual|unlogged|or` + gap + `replace)` + gap + `)*(?:table|schema|database|type)` + gap + name), say: "add the table"},
	{re: regexp.MustCompile(`(?is)\balter` + gap + `table` + gap + name), say: "change the table"},
	{re: regexp.MustCompile(`(?is)\b(?:create|drop|alter)` + gap + `(?:(?:unique|temp|temporary|or` + gap + `replace)` + gap + `)*(?:index|trigger|view|function|procedure|sequence|policy|role|constraint)` + gap + name), say: "change the index, trigger or rule"},
}

// migrations: changed migration files, and schema-changing SQL in code.
func migrations(c *change) *Flag {
	var files, added, edited, gone, helper []string
	var loses, changes, inCode []string
	for _, f := range c.files {
		is := f.any(isMigration) && !f.isTest()
		if is {
			files = append(files, f.name())
			switch {
			case ext(f.name()) == ".go":
				helper = append(helper, f.name())
			case f.new == "":
				gone = append(gone, f.name())
			case f.old == "":
				added = append(added, f.name())
			default:
				edited = append(edited, f.name())
			}
		}
		if f.isTest() || isProse(f.name()) {
			continue
		}
		t := f.plain()
		if e := ext(f.name()); e == ".sql" || e == ".ddl" {
			t = stripSQLComments(f.text)
		}
		found := false
		for _, r := range sqlRules {
			if r.data && !is {
				continue
			}
			for _, m := range r.re.FindAllSubmatchIndex(t.b, -1) {
				if !t.fresh(m[0], m[1]) {
					continue
				}
				what := ""
				if len(m) > 3 && m[2] >= 0 {
					what = tidySQL(string(t.b[m[2]:m[3]]))
				}
				if len(m) > 5 && m[4] >= 0 {
					what += "." + tidySQL(string(t.b[m[4]:m[5]]))
				}
				if r.lose {
					loses = append(loses, r.say+" "+what)
				} else {
					changes = append(changes, r.say+" "+what)
				}
				found = true
			}
		}
		if found && !is {
			inCode = append(inCode, f.name())
			files = append(files, f.name())
		}
	}
	if len(files) == 0 {
		return nil
	}
	if c.in.Review.Rollback && len(gone) > 0 {
		return flag(IDMigrations, Look, "Going back does not undo database changes", files,
			about("These database changes came after the version you are going back to, and will stay in the database:", short(gone)),
			about("These come back or change too:", short(append(append(added, edited...), helper...))),
			"The older version may not work with the newer database.")
	}
	title := "Changes the database"
	last := "No statement that deletes or renames anything was found, but read the file if the data matters."
	if len(loses) > 0 {
		title, last = "Deletes or renames things in the database", "What it deletes can only come back from a backup."
	}
	return flag(IDMigrations, Look, title, files,
		about("New:", short(added)),
		about("Already released before, and now edited (it may not run again where it already ran):", short(edited)),
		about("Removed:", short(gone)),
		about("The code that runs them changed:", helper),
		about("Database statements in the program itself:", inCode),
		about("It will", loses),
		about("It also will", changes),
		last, "Going back to an older version does not undo this.")
}

// short is the files' last two path parts.
func short(ps []string) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = path.Join(path.Base(path.Dir(p)), path.Base(p))
	}
	return out
}

var (
	existsRE = regexp.MustCompile(`(?is)^if\b.*?\bexists\b`)
	gapRE    = regexp.MustCompile(`(?s)` + gap)
)

// tidySQL is a name as it is in a statement, without "if exists" and quotes.
func tidySQL(s string) string {
	s = existsRE.ReplaceAllString(gapRE.ReplaceAllString(s, " "), "")
	return strings.Trim(strings.TrimSpace(s), "\"'`[]")
}

// stripSQLComments replaces the comments of SQL text with a space, so that
// prose about a table is no statement about it. Quoted text stays, so a
// "--" in a string hides nothing. It starts outside any string or comment,
// and starts again after a gap between hunks ("\x00"). A quote or comment
// that is never closed is taken as text.
func stripSQLComments(m marked) marked {
	var out marked
	for from := 0; from <= len(m.b); {
		to := len(m.b)
		if i := bytes.IndexByte(m.b[from:], 0); i >= 0 {
			to = from + i
		}
		stripOne(&out, m.b[from:to], m.new[from:to])
		if to < len(m.b) {
			out.add("\x00", false)
		}
		from = to + 1
	}
	return out
}

func stripOne(out *marked, b []byte, isNew []bool) {
	keep := func(from, to int) {
		out.b = append(out.b, b[from:to]...)
		out.new = append(out.new, isNew[from:to]...)
	}
	// Not found once is not found later: each is searched for in vain once.
	missing := map[string]bool{}
	end := func(close string, from int) int {
		if missing[close] || len(missing) > 100 || from > len(b) {
			return -1
		}
		if j := bytes.Index(b[from:], []byte(close)); j >= 0 {
			return from + j + len(close)
		}
		missing[close] = true
		return -1
	}
	for i := 0; i < len(b); {
		e := i + 1
		switch {
		case b[i] == '\'' || b[i] == '"' || b[i] == '`':
			if j := end(string(b[i]), i+1); j > 0 {
				e = j
			}
		case b[i] == '$':
			// PostgreSQL's $tag$ ... $tag$.
			if t := dollarRE.Find(b[i:min(len(b), i+80)]); t != nil {
				if j := end(string(t), i+len(t)); j > 0 {
					e = j
				}
			}
		case bytes.HasPrefix(b[i:], []byte("--")):
			e = len(b)
			if j := bytes.IndexByte(b[i:], '\n'); j >= 0 {
				e = i + j
			}
			i = e
			continue
		case bytes.HasPrefix(b[i:], []byte("/*")) && !bytes.HasPrefix(b[i:], []byte("/*!")):
			if j := end("*/", i+2); j > 0 {
				out.add(" ", false)
				i = j
				continue
			}
		}
		keep(i, e)
		i = e
	}
}

var dollarRE = regexp.MustCompile(`^\$[A-Za-z_][A-Za-z_0-9]*\$|^\$\$`)
