package checks

import (
	"regexp"
	"strings"
)

// Running other programs, and leaving the language's safety: os/exec,
// syscall, unsafe, cgo, plugins, assembly, scripts made from text.

type risky struct {
	re  *regexp.Regexp
	say string
}

const (
	q = `["\x60]`
	// Where an import may stand: alone on its line or after import, "(" or
	// ";", with any alias and comments. ("C" and "plugin" are ordinary words
	// elsewhere.)
	importAt  = `(?:^|;|\bimport\b|\bimport\s*\(|\*/)[ \t]*(?:/\*[^\n]*?\*/[ \t]*)?(?:[\w.]+[ \t]+)?`
	importEnd = `[ \t]*(?:$|;|\)|//|/\*)`
)

var (
	riskyGo = []risky{
		{regexp.MustCompile(`(?m)` + q + `os/exec` + q + `|\bexec\.(?:Command|CommandContext|LookPath)\b|\bos\.StartProcess\b|\bsyscall\.(?:Exec|ForkExec|StartProcess)\b|\bunix\.Exec\b`), "run other programs"},
		{regexp.MustCompile(`(?m)` + q + `(?:syscall|golang\.org/x/sys(?:/[\w/]+)?)` + q + `|\bsyscall\.\w+`), "call the operating system directly"},
		{regexp.MustCompile(`(?m)` + importAt + q + `unsafe` + q + importEnd + `|\bunsafe\.\w+|//go:linkname\b|//go:nosplit\b|//go:noescape\b`), "bypass the language's memory safety"},
		{regexp.MustCompile(`(?m)` + importAt + q + `C` + q + importEnd + `|` + q + `runtime/cgo` + q + `|^\s*(?://|/\*)?\s*#cgo\b|//go:cgo_|\bC\.[a-z]\w*\(`), "run code written in C"},
		{regexp.MustCompile(`(?m)` + importAt + q + `plugin` + q + importEnd + `|\bplugin\.Open\b`), "load code while it runs"},
	}
	riskyAny = []risky{
		{regexp.MustCompile(`\beval\s*\(|\bnew\s+Function\s*\(|\bsetTimeout\s*\(\s*["'\x60]`), "run script made from text"},
		{regexp.MustCompile(`\bchild_process\b|\bDeno\.(?:run|Command)\b|\bBun\.spawn\b`), "run other programs"},
		{regexp.MustCompile(`(?i)\bload_extension\s*\(`), "load code into the database"},
	}
	// Any import of one of the packages, with what it is called in the file.
	aliasRE = regexp.MustCompile(`(?m)(?:^|;|\bimport\b|\(|\*/)[ \t]*(?:([\w.]+)[ \t]+)?["\x60](os/exec|syscall|unsafe|plugin|golang\.org/x/sys(?:/[\w/]+)?)["\x60]`)

	aliasSay = map[string]string{"os/exec": "run other programs", "unsafe": "bypass the language's memory safety", "plugin": "load code while it runs"}
)

func process(c *change) *Flag {
	var files, says []string
	for _, f := range c.files {
		if f.new == "" || f.isTest() || f.any(isProse) && !f.any(isCodeName) {
			continue
		}
		n := len(says)
		if f.old == "" || ext(f.old) != ext(f.new) || f.binary {
			switch ext(f.new) {
			case ".s", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".m", ".syso", ".a", ".o", ".so", ".dylib", ".dll", ".wasm", ".exe":
				says = append(says, "include compiled or machine-level code")
			}
		} else if e := ext(f.new); (e == ".s" || e == ".c" || e == ".cc" || e == ".cpp" || e == ".h") && len(f.added) > 0 {
			says = append(says, "include compiled or machine-level code")
		}
		t := f.plain()
		rules := riskyAny
		if e := ext(f.new); e == ".go" || e == ".templ" {
			rules = append(append([]risky{}, riskyGo...), riskyAny...)
		}
		for _, r := range rules {
			for _, m := range r.re.FindAllIndex(t.b, -1) {
				if t.fresh(m[0], m[1]) {
					says = append(says, r.say)
					break
				}
			}
		}
		// The package was there already, perhaps under another name, and
		// added lines use it.
		if ext(f.new) == ".go" || ext(f.new) == ".templ" {
			for _, m := range aliasRE.FindAllSubmatch(t.b, -1) {
				alias, pkg := string(m[1]), string(m[2])
				say := aliasSay[pkg]
				if say == "" {
					say = "call the operating system directly"
				}
				switch alias {
				case "_":
					continue
				case ".":
					if len(f.added) > 0 {
						says = append(says, say)
					}
					continue
				case "", "import":
					alias = pkg[strings.LastIndexByte(pkg, '/')+1:]
				}
				re, err := regexp.Compile(`\b` + regexp.QuoteMeta(alias) + `\s*\.\s*\w`)
				if err != nil {
					continue
				}
				for _, m := range re.FindAllIndex(t.b, -1) {
					if t.fresh(m[0], m[1]) {
						says = append(says, say)
						break
					}
				}
			}
		}
		if len(says) > n {
			files = append(files, f.new)
		}
	}
	if len(files) == 0 {
		return nil
	}
	return flag(IDProcess, Look, "Can run other programs or low-level code", files,
		about("Added code can", says))
}
