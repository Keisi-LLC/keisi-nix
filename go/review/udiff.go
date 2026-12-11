package review

import (
	"bytes"
	"strconv"
)

// UnifiedDiff is the hunks of `diff -a -u old new` with its first two lines
// (the --- and +++ lines) dropped, as keisi-ship's sensitive_patch prints it
// (tools/keisi-ship lines 480-485): three lines of context, "@@ -l,s +l,s @@"
// headers as GNU and BSD diff write them, "\ No newline at end of file"
// after a last line without one, every byte as it is (-a: a NUL does not
// make it binary). Identical inputs give nothing.
//
// It is a minimal diff (Myers) while that is cheap; past a cost bound the
// differing middle is shown as removed then added in full, so the output is
// always a correct diff, never a partial one. Hunk boundaries may differ
// from /usr/bin/diff's where several minimal diffs exist.
func UnifiedDiff(old, new []byte) []byte {
	a, b := splitLines(old), splitLines(new)
	ops := diffOps(a, b)
	return formatHunks(a, b, ops, 3)
}

// splitLines splits after each newline; a last line without one is kept as
// it is, so "x" and "x\n" differ, as they do for diff.
func splitLines(s []byte) []string {
	var out []string
	for len(s) > 0 {
		i := bytes.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, string(s))
			break
		}
		out = append(out, string(s[:i+1]))
		s = s[i+1:]
	}
	return out
}

type opKind byte

const (
	opEq opKind = iota
	opDel
	opIns
)

// Bounds on the Myers search: edit distance and work.
const (
	myersMaxD    = 2048
	myersMaxWork = 50_000_000
)

func diffOps(a, b []string) []opKind {
	// Common prefix and suffix.
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	am, bm := a[pre:len(a)-suf], b[pre:len(b)-suf]
	// Lines to numbers.
	ids := map[string]int32{}
	num := func(ls []string) []int32 {
		out := make([]int32, len(ls))
		for i, l := range ls {
			id, ok := ids[l]
			if !ok {
				id = int32(len(ids))
				ids[l] = id
			}
			out[i] = id
		}
		return out
	}
	mid, ok := myers(num(am), num(bm))
	if !ok {
		mid = make([]opKind, 0, len(am)+len(bm))
		for range am {
			mid = append(mid, opDel)
		}
		for range bm {
			mid = append(mid, opIns)
		}
	}
	ops := make([]opKind, 0, pre+len(mid)+suf)
	for i := 0; i < pre; i++ {
		ops = append(ops, opEq)
	}
	ops = append(ops, mid...)
	for i := 0; i < suf; i++ {
		ops = append(ops, opEq)
	}
	// Within each run of changes, removals first, then additions.
	for i := 0; i < len(ops); {
		if ops[i] == opEq {
			i++
			continue
		}
		j, d := i, 0
		for j < len(ops) && ops[j] != opEq {
			if ops[j] == opDel {
				d++
			}
			j++
		}
		for k := i; k < j; k++ {
			if k-i < d {
				ops[k] = opDel
			} else {
				ops[k] = opIns
			}
		}
		i = j
	}
	return ops
}

// myers is the greedy forward O((N+M)D) algorithm, with the V vector of
// each round kept for the walk back; false if the bounds are exceeded.
func myers(a, b []int32) ([]opKind, bool) {
	n, m := len(a), len(b)
	if n == 0 || m == 0 {
		ops := make([]opKind, 0, n+m)
		for i := 0; i < n; i++ {
			ops = append(ops, opDel)
		}
		for i := 0; i < m; i++ {
			ops = append(ops, opIns)
		}
		return ops, true
	}
	max := n + m
	off := max + 1
	v := make([]int32, 2*max+3)
	var trace [][]int32
	work := 0
	for d := 0; d <= max; d++ {
		if d > myersMaxD {
			return nil, false
		}
		// The state after round d-1, for k in [-d, d].
		snap := make([]int32, 2*d+1)
		copy(snap, v[off-d:off+d+1])
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || k != d && v[off+k-1] < v[off+k+1] {
				x = int(v[off+k+1])
			} else {
				x = int(v[off+k-1]) + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
				work++
			}
			work++
			if work > myersMaxWork {
				return nil, false
			}
			v[off+k] = int32(x)
			if x >= n && y >= m {
				return backtrack(trace, n, m, d, k), true
			}
		}
	}
	return nil, false
}

func backtrack(trace [][]int32, n, m, dEnd, kEnd int) []opKind {
	var rev []opKind
	x, y := n, m
	for d := dEnd; d > 0; d-- {
		vp := trace[d] // after round d-1; index k+d
		k := x - y
		var pk int
		if k == -d || k != d && vp[k-1+d] < vp[k+1+d] {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := int(vp[pk+d])
		py := px - pk
		// The edit from (px, py), then the snake to (x, y).
		sx, sy := px, py+1 // insertion (down)
		edit := opIns
		if pk == k-1 {
			sx, sy = px+1, py // deletion (right)
			edit = opDel
		}
		for x > sx && y > sy {
			rev = append(rev, opEq)
			x--
			y--
		}
		rev = append(rev, edit)
		x, y = px, py
	}
	for x > 0 && y > 0 {
		rev = append(rev, opEq)
		x--
		y--
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func formatHunks(a, b []string, ops []opKind, ctx int) []byte {
	// Positions in a and b before each op.
	ai := make([]int, len(ops)+1)
	bi := make([]int, len(ops)+1)
	for i, o := range ops {
		ai[i+1], bi[i+1] = ai[i], bi[i]
		if o != opIns {
			ai[i+1]++
		}
		if o != opDel {
			bi[i+1]++
		}
	}
	var out bytes.Buffer
	i := 0
	for {
		for i < len(ops) && ops[i] == opEq {
			i++
		}
		if i >= len(ops) {
			break
		}
		start := i - ctx
		if start < 0 {
			start = 0
		}
		// The last change of this hunk: the next change is within 2*ctx
		// equal lines.
		last := i
		for j := i + 1; j < len(ops); j++ {
			if ops[j] == opEq {
				continue
			}
			if j-last-1 > 2*ctx {
				break
			}
			last = j
		}
		end := last + 1 + ctx
		if end > len(ops) {
			end = len(ops)
		}
		out.WriteString("@@ -")
		out.WriteString(rng(ai[start], ai[end]-ai[start]))
		out.WriteString(" +")
		out.WriteString(rng(bi[start], bi[end]-bi[start]))
		out.WriteString(" @@\n")
		for k := start; k < end; k++ {
			var l string
			switch ops[k] {
			case opEq:
				out.WriteByte(' ')
				l = a[ai[k]]
			case opDel:
				out.WriteByte('-')
				l = a[ai[k]]
			case opIns:
				out.WriteByte('+')
				l = b[bi[k]]
			}
			out.WriteString(l)
			if len(l) == 0 || l[len(l)-1] != '\n' {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}
		i = end
	}
	return out.Bytes()
}

// rng is a hunk range: "l" for one line, "l,s" otherwise, and for an empty
// range the line before it.
func rng(start, n int) string {
	switch n {
	case 0:
		return strconv.Itoa(start) + ",0"
	case 1:
		return strconv.Itoa(start + 1)
	}
	return strconv.Itoa(start+1) + "," + strconv.Itoa(n)
}
