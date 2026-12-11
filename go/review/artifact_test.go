package review

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fetchArtifact(t *testing.T, f *fake, o Options) (*Artifact, error) {
	t.Helper()
	r := f.reviewer(t, o)
	ref, err := r.FindArtifact(ctx, "sharedgrove", TAG, SHA)
	noTokenLeak(t, f, err)
	if err != nil {
		return nil, err
	}
	art, err := r.DownloadArtifact(ctx, "sharedgrove", ref, t.TempDir())
	noTokenLeak(t, f, err)
	return art, err
}

// "happy path" (the artifact half), "happy path: artifacts are looked up per
// accepted run, never repo-wide", and the redirect to storage without the
// token.
func TestArtifactHappyPath(t *testing.T) {
	f := newCase(t, "", "")
	art, err := fetchArtifact(t, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(elfBin)
	if art.Name != "sharedgrove-"+SHA || art.ID != 9001 || art.RunID != 501 || art.SHA256 != hex.EncodeToString(sum[:]) || art.Size != int64(len(elfBin)) {
		t.Errorf("%+v", art)
	}
	for _, p := range []string{art.ZipPath, art.BinPath} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o600 || !st.Mode().IsRegular() {
			t.Errorf("%s: %v %v", p, err, st.Mode())
		}
	}
	b, _ := os.ReadFile(art.BinPath)
	if !bytes.Equal(b, elfBin) {
		t.Errorf("binary differs")
	}
	if !f.requested("/actions/runs/501/artifacts?name=sharedgrove-"+SHA+"&per_page=100") || f.requested("/actions/artifacts?") ||
		f.requested("/actions/runs/502/") || !f.requested("/actions/workflows/111/runs?head_sha="+SHA+"&event=push&status=success&per_page=100") {
		t.Errorf("requests: %+v", f.requests())
	}
	storage := 0
	for _, l := range f.requests() {
		if l.Server == "storage" {
			storage++
			if l.Auth != "" {
				t.Errorf("token sent to storage")
			}
		}
	}
	if storage != 1 {
		t.Errorf("%d storage requests", storage)
	}
	// DownloadArtifact refuses to overwrite.
	r := f.reviewer(t, Options{})
	dir := filepath.Dir(art.ZipPath)
	if _, err := r.DownloadArtifact(ctx, "sharedgrove", art.ArtifactRef, dir); !strings.Contains(err.Error(), "cannot create") {
		t.Errorf("overwrote: %v", err)
	}
}

// The artifact cases of keisi-ship-test.sh (lines 2019-2117) and more.
func TestArtifactRefusals(t *testing.T) {
	runs := func(rs ...string) string { return `{"workflow_runs":[` + strings.Join(rs, ",") + `]}` }
	arts := func(as ...string) string { return `{"artifacts":[` + strings.Join(as, ",") + `]}` }
	name := "sharedgrove-" + SHA
	zipOf := func(t *testing.T, ents ...zipEnt) func(f *fake) {
		return func(f *fake) { f.setb("actions_artifacts_9001_zip", mkzip(t, ents...)) }
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, f *fake)
		code  Code
		msg   string
	}{
		{"no artifact in the accepted run", func(t *testing.T, f *fake) { f.set("actions_runs_501_artifacts", `{"artifacts":[]}`) },
			CodeNoArtifact, "no artifact named " + name + " in the release.yml runs"},
		{"artifact expired", func(t *testing.T, f *fake) {
			f.set("actions_runs_501_artifacts", arts(artifactJSON(9001, name, 501, true, SHA)))
		}, CodeArtifactExpired, "has expired"},
		{"artifact listed under a run it does not belong to", func(t *testing.T, f *fake) {
			f.set("actions_runs_501_artifacts", arts(artifactJSON(9002, name, 502, false, SHA)))
		}, CodeArtifactForeign, "is listed under a release.yml run it does not belong to"},
		{"artifact whose run claims another commit", func(t *testing.T, f *fake) {
			f.set("actions_runs_501_artifacts", arts(artifactJSON(9003, name, 501, false, OTHER_SHA)))
		}, CodeArtifactForeign, "does not belong to"},
		{"artifact with no head sha", func(t *testing.T, f *fake) {
			f.set("actions_runs_501_artifacts", `{"artifacts":[{"id":9001,"name":"`+name+`","expired":false,"workflow_run":{"id":501}}]}`)
		}, CodeArtifactForeign, "does not belong to"},
		{"artifact with another name is ignored", func(t *testing.T, f *fake) {
			f.set("actions_runs_501_artifacts", arts(artifactJSON(9004, "sharedgrove-"+OTHER_SHA, 501, false, SHA)))
		}, CodeNoArtifact, "no artifact named " + name},
		{"artifact list unreadable", func(t *testing.T, f *fake) { f.del("actions_runs_501_artifacts") }, CodeNoArtifact, "cannot list the artifacts of run 501"},
		{"only runs from other events, branches, workflows or commits", func(t *testing.T, f *fake) {
			f.set("actions_workflows_111_runs", runs(
				runJSON(502, "workflow_dispatch", TAG, SHA, "success", ""),
				runJSON(503, "push", "main", SHA, "success", ""),
				runJSON(504, "push", TAG, SHA, "failure", ""),
				runJSON(505, "push", TAG, SHA, "success", ".github/workflows/deploy.yml"),
				runJSON(506, "push", TAG, OTHER_SHA, "success", ""),
				strings.Replace(runJSON(508, "push", TAG, SHA, "success", ""), `"workflow_id":111`, `"workflow_id":112`, 1),
				strings.Replace(runJSON(509, "push", TAG, SHA, "success", ""), `"status":"completed"`, `"status":"in_progress"`, 1),
			))
		}, CodeNoRun, "no successful push run of .github/workflows/release.yml for " + TAG + " at " + SHA},
		{"run from a fork is refused", func(t *testing.T, f *fake) {
			f.set("actions_workflows_111_runs", runs(strings.Replace(runJSON(501, "push", TAG, SHA, "success", ""), `"head_repository":{"id":7}`, `"head_repository":{"id":8}`, 1)))
		}, CodeNoRun, "no successful push run"},
		{"run with no head repository is refused", func(t *testing.T, f *fake) {
			f.set("actions_workflows_111_runs", runs(strings.Replace(runJSON(501, "push", TAG, SHA, "success", ""), `,"head_repository":{"id":7}`, ``, 1)))
		}, CodeNoRun, "no successful push run"},
		{"run with neither repository id is refused", func(t *testing.T, f *fake) {
			f.set("actions_workflows_111_runs", runs(strings.Replace(runJSON(501, "push", TAG, SHA, "success", ""), `,"repository":{"id":7},"head_repository":{"id":7}`, ``, 1)))
		}, CodeNoRun, "no successful push run"},
		{"run with null repository ids is refused", func(t *testing.T, f *fake) {
			f.set("actions_workflows_111_runs", runs(strings.Replace(runJSON(501, "push", TAG, SHA, "success", ""), `"repository":{"id":7},"head_repository":{"id":7}`, `"repository":{"id":null},"head_repository":null`, 1)))
		}, CodeNoRun, "no successful push run"},
		{"bad run id", func(t *testing.T, f *fake) {
			f.set("actions_workflows_111_runs", runs(strings.Replace(runJSON(501, "push", TAG, SHA, "success", ""), `"id":501`, `"id":"501; x"`, 1)))
		}, CodeNoRun, "bad run id"},
		{"release.yml missing", func(t *testing.T, f *fake) { f.del("actions_workflows_release.yml") }, CodeNoWorkflow, "has no .github/workflows/release.yml workflow"},
		{"release.yml at another path", func(t *testing.T, f *fake) {
			f.set("actions_workflows_release.yml", `{"id":111,"path":".github/workflows/x\u001b.yml"}`)
		}, CodeNoWorkflow, "has path '.github/workflows/x?.yml'"},
		{"download fails", func(t *testing.T, f *fake) { f.del("actions_artifacts_9001_zip") }, CodeDownloadFailed,
			"download of artifact " + name + " (id 9001, run 501) failed"},
		{"artifact holding an extra file", func(t *testing.T, f *fake) {
			zipOf(t, zipEnt{name: "sharedgrove.bin", body: elfBin}, zipEnt{name: "postinstall.sh", body: []byte("#!/bin/sh\n")})(f)
		}, CodeArtifactContents, "must hold exactly sharedgrove.bin; it holds: sharedgrove.bin postinstall.sh"},
		{"artifact holding two entries of the same name", func(t *testing.T, f *fake) {
			zipOf(t, zipEnt{name: "sharedgrove.bin", body: elfBin}, zipEnt{name: "sharedgrove.bin", body: []byte("\177ELF other")})(f)
		}, CodeArtifactContents, "must hold exactly sharedgrove.bin"},
		{"artifact holding the wrong file", func(t *testing.T, f *fake) { zipOf(t, zipEnt{name: "citadel.bin", body: elfBin})(f) },
			CodeArtifactContents, "must hold exactly sharedgrove.bin"},
		{"artifact holding a directory path", func(t *testing.T, f *fake) {
			zipOf(t, zipEnt{name: "sub/"}, zipEnt{name: "sub/sharedgrove.bin", body: elfBin})(f)
		}, CodeArtifactContents, "must hold exactly sharedgrove.bin"},
		{"artifact holding ../sharedgrove.bin", func(t *testing.T, f *fake) { zipOf(t, zipEnt{name: "../sharedgrove.bin", body: elfBin})(f) },
			CodeArtifactContents, "it holds: ../sharedgrove.bin"},
		{"artifact holding /sharedgrove.bin", func(t *testing.T, f *fake) { zipOf(t, zipEnt{name: "/sharedgrove.bin", body: elfBin})(f) },
			CodeArtifactContents, "must hold exactly"},
		{"artifact entry name with an escape", func(t *testing.T, f *fake) { zipOf(t, zipEnt{name: "x\x1b[2K.bin", body: elfBin})(f) },
			CodeArtifactContents, "it holds: x?[2K.bin"},
		{"artifact binary is a symlink", func(t *testing.T, f *fake) {
			zipOf(t, zipEnt{name: "sharedgrove.bin", body: []byte("/etc/passwd"), symlink: true})(f)
		}, CodeArtifactContents, "not a regular file"},
		{"artifact binary is a directory", func(t *testing.T, f *fake) { zipOf(t, zipEnt{name: "sharedgrove.bin/"})(f) },
			CodeArtifactContents, "must hold exactly"},
		{"artifact binary is not ELF", func(t *testing.T, f *fake) {
			zipOf(t, zipEnt{name: "sharedgrove.bin", body: []byte("#!/bin/sh\necho hi\n")})(f)
		},
			CodeArtifactNotELF, "is not an ELF binary"},
		{"artifact binary is empty", func(t *testing.T, f *fake) { zipOf(t, zipEnt{name: "sharedgrove.bin"})(f) }, CodeArtifactEmpty, "is empty"},
		{"artifact is not a zip", func(t *testing.T, f *fake) { f.set("actions_artifacts_9001_zip", "not a zip") }, CodeArtifactBadZip, "is not a readable zip file"},
		{"artifact zip over the cap", func(t *testing.T, f *fake) {
			zipOf(t, zipEnt{name: "sharedgrove.bin", body: append(append([]byte{}, elfBin...), bytes.Repeat([]byte{7}, 5000)...)})(f)
		}, CodeArtifactTooLarge, "larger than 4096 bytes"},
		{"binary over the cap (a zip bomb)", func(t *testing.T, f *fake) {
			zipOf(t, zipEnt{name: "sharedgrove.bin", body: append(append([]byte{}, elfBin...), make([]byte, 100000)...), method: zip.Deflate})(f)
		}, CodeArtifactTooLarge, "larger than 65536 bytes"},
		{"binary larger than its header says", func(t *testing.T, f *fake) {
			z := mkzip(t, zipEnt{name: "sharedgrove.bin", body: append(append([]byte{}, elfBin...), make([]byte, 70000)...), method: zip.Deflate})
			f.setb("actions_artifacts_9001_zip", lieAboutSize(t, z, 100))
		}, CodeArtifactBadZip, "cannot extract"},
		{"binary with a bad checksum", func(t *testing.T, f *fake) {
			z := mkzip(t, zipEnt{name: "sharedgrove.bin", body: elfBin, method: zip.Store})
			i := bytes.Index(z, elfBin)
			z[i+5] ^= 0xff
			f.setb("actions_artifacts_9001_zip", z)
		}, CodeArtifactBadZip, "cannot extract"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCase(t, "", "")
			tc.setup(t, f)
			_, err := fetchArtifact(t, f, Options{MaxArtifactZip: 4096, MaxBinary: 65536})
			wantCode(t, err, tc.code, tc.msg)
			if !printable(err.Error()) {
				t.Errorf("unprintable: %q", err.Error())
			}
		})
	}
}

// lieAboutSize rewrites the single entry's uncompressed size in both headers.
func lieAboutSize(t *testing.T, z []byte, size uint32) []byte {
	t.Helper()
	z = append([]byte(nil), z...)
	// Central directory header: signature 0x02014b50, uncompressed size at +24.
	i := bytes.Index(z, []byte{0x50, 0x4b, 0x01, 0x02})
	if i < 0 {
		t.Fatal("no central directory")
	}
	binary.LittleEndian.PutUint32(z[i+24:], size)
	return z
}

// "newest live artifact across accepted runs wins"; two live ones: the
// highest id.
func TestArtifactNewestWins(t *testing.T) {
	name := "sharedgrove-" + SHA
	f := newCase(t, "", "")
	f.set("actions_workflows_111_runs", `{"workflow_runs":[`+runJSON(501, "push", TAG, SHA, "success", "")+","+runJSON(507, "push", TAG, SHA, "success", "")+`]}`)
	f.set("actions_runs_501_artifacts", `{"artifacts":[`+artifactJSON(9001, name, 501, true, SHA)+`]}`)
	f.set("actions_runs_507_artifacts", `{"artifacts":[`+artifactJSON(9005, name, 507, false, SHA)+`]}`)
	f.setb("actions_artifacts_9005_zip", []byte(f.get("actions_artifacts_9001_zip")))
	art, err := fetchArtifact(t, f, Options{})
	if err != nil || art.ID != 9005 || art.RunID != 507 || !f.requested("/actions/artifacts/9005/zip") {
		t.Fatalf("%+v %v", art, err)
	}

	f = newCase(t, "", "")
	f.set("actions_workflows_111_runs", `{"workflow_runs":[`+runJSON(501, "push", TAG, SHA, "success", "")+","+runJSON(507, "push", TAG, SHA, "success", "")+`]}`)
	f.set("actions_runs_501_artifacts", `{"artifacts":[`+artifactJSON(9010, name, 501, false, SHA)+`]}`)
	f.set("actions_runs_507_artifacts", `{"artifacts":[`+artifactJSON(9005, name, 507, false, SHA)+`,`+artifactJSON(9002, name, 501, false, SHA)+`]}`)
	f.setb("actions_artifacts_9010_zip", []byte(f.get("actions_artifacts_9001_zip")))
	art, err = fetchArtifact(t, f, Options{})
	if err != nil || art.ID != 9010 || art.RunID != 501 {
		t.Fatalf("%+v %v", art, err)
	}
}
