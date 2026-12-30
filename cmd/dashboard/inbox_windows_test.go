package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"winlock/internal/evidence"
	"winlock/internal/inbox"
	"winlock/internal/operations"
	"winlock/internal/watch"
)

// Only for a disposable, newly installed test VM. Never replace existing settings.
func TestNativeIncidentWorkflow(t *testing.T) {
	if os.Getenv("WINLOCK_INBOX_DRILL") != "1" {
		t.Skip("disposable Windows VM only")
	}
	base, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(base, "WinLock")
	if _, e = guard(root); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"watches.json", "alerts.json", "decisions.json"} {
		if _, err := os.Lstat(filepath.Join(root, "secrets", name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("requires a clean VM", name)
		}
	}
	var names []string
	for range 2 {
		f, err := os.CreateTemp(root, "training-*.txt")
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, f.Name())
		defer func(path string) {
			if e := os.Remove(path); e != nil {
				t.Error(e)
			}
		}(f.Name())
		_, err = f.WriteString("original")
		if closeErr := f.Close(); closeErr != nil || err != nil {
			t.Fatal(err, closeErr)
		}
	}
	rules := evidence.DefaultDecisions()
	rules.Enabled = true
	rules.Revision = 1
	rules.Owner = "S-1-5-18"
	rules.FileThreshold = 1
	rules.Exclude = []string{names[1]}
	if _, e = saveDecisions(root, rules); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(filepath.Join(root, "secrets", "decisions.json"))
	policy := evidence.DefaultAlerts()
	policy.Enabled = true
	policy.Rules = []string{"FIM-01"}
	if e = writeAlerts(root, policy); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(filepath.Join(root, "secrets", "alerts.json"))
	if e = writeSetting(root, "watches.json", names); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(filepath.Join(root, "secrets", "watches.json"))
	restart := func() {
		if _, err := serviceAction(root, "restart"); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(after int64, changed bool) evidence.Sample {
		end := time.Now().Add(95 * time.Second)
		for time.Now().Before(end) {
			v, err := (&Console{}).Snapshot()
			if err == nil && v.Latest.Sequence > after && v.Latest.Files[names[0]] != "" && v.Latest.Files[names[1]] != "" && v.Latest.Alerts != nil && v.Latest.Alerts.Enabled {
				if v.InboxWarning != "" {
					t.Fatal(v.InboxWarning)
				}
				if changed && len(v.Latest.Alerts.Recent) < 2 {
					t.Fatal("second file suppressed")
				}
				return v.Latest
			}
			time.Sleep(time.Second)
		}
		t.Fatal("service never returned expected observations")
		return evidence.Sample{}
	}
	restart()
	first := wait(0, false)
	for _, name := range names {
		if e = os.WriteFile(name, []byte("approved exercise"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	second := wait(first.Sequence, true)
	restart()
	third := wait(second.Sequence, true)
	if third.Decisions == nil || third.Decisions.Warning != "" {
		t.Fatal("missing decision state")
	}
	outcomes := map[string]string{}
	for _, r := range third.Decisions.Recent {
		if r.Rule == "FIM-01" {
			outcomes[r.Target] = r.Outcome
		}
	}
	if outcomes[names[0]] != "Review" || outcomes[names[1]] != "Excluded" {
		t.Fatal(outcomes)
	}
	t.Log("Review and excluded results persisted across restart")
	board, err := operations.Protect(root, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, item := range board.Items {
		if item.Target == names[1] {
			t.Fatal("excluded file created a proposal")
		}
		if item.Target != names[0] {
			continue
		}
		found++
		if item.Status != "Pending" || item.Sequence != second.Sequence || len(item.Actions) == 0 {
			t.Fatal("unexpected proposal", item)
		}
		q := Request{Group: "Protect", Target: item.ID, Revision: item.Revision, Action: "Approve simulation"}
		r, err := resolve(root, q)
		if err != nil || r.Identity != item.Revision {
			t.Fatal("proposal unavailable", err)
		}
	}
	if found != 1 {
		t.Fatal("missing or duplicate review")
	}
	t.Log("Protect preserved one eligible proposal and honored exclusion")
	q, e := inbox.Open(inbox.Path(root))
	if e != nil {
		t.Fatal(e)
	}
	defer q.Close()
	b, e := inbox.List(q)
	if e != nil {
		t.Fatal(e)
	}
	var seen int
	for _, r := range b.Items {
		if r.Target != names[0] && r.Target != names[1] {
			continue
		}
		seen++
		if r.Count != 1 || r.Timeline[0].Before != first.Files[r.Target] || r.Timeline[0].After != second.Files[r.Target] {
			t.Fatal("incorrect incident evidence")
		}
		if r.Target != names[0] {
			continue
		}
		db, e := watch.Open(filepath.Join(root, "releases", "investigations.db"))
		if e != nil {
			t.Fatal(e)
		}
		defer db.Close()
		id, e := watch.Import(db, r, "lab", "Windows incident workflow", time.Now())
		if e != nil {
			t.Fatal(e)
		}
		again, e := watch.Import(db, r, "lab", "repeat import", time.Now())
		if e != nil || again != id {
			t.Fatal("duplicate import", e)
		}
		if _, e = watch.Evidence(db, id); e != nil {
			t.Fatal(e)
		}
		if e = inbox.Update(q, r.ID, r.Revision, "Acknowledge", "lab", "checking", time.Now()); e != nil {
			t.Fatal(e)
		}
		if e = inbox.Update(q, r.ID, r.Revision+1, "Resolve", "lab", "test complete", time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	if seen != 2 {
		t.Fatal("expected both files")
	}
	t.Log("two independent file changes, restart, digest verification, case deduplication and resolution passed")
}

func TestDecisionRevisionGuard(t *testing.T) {
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "secrets"), 0700); e != nil {
		t.Fatal(e)
	}
	old, e := decisionConfig(root)
	if e != nil {
		t.Fatal(e)
	}
	q := Request{Group: "Decisions", Revision: old.Revision, Decisions: old.Policy}
	q.Decisions.Owner = "S-1-5-18"
	q.Decisions.Revision++
	q.Decisions.Enabled = true
	if _, e = resolve(root, q); e != nil {
		t.Fatal(e)
	}
	if _, e = saveDecisions(root, q.Decisions); e != nil {
		t.Fatal(e)
	}
	if _, e = resolve(root, q); e == nil {
		t.Fatal("stale settings accepted")
	}
}

func TestNativeRecoveryReboot(t *testing.T) {
	stage := os.Getenv("WINLOCK_RECOVERY_DRILL")
	if stage != "pause" && stage != "verify" {
		t.Skip("disposable Windows VM only")
	}
	base, e := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(base, "WinLock")
	if _, e = guard(root); e != nil {
		t.Fatal(e)
	}
	step := func(action string, g int64) operations.Safety {
		t.Helper()
		s, e := operations.Recovery(root, time.Now(), action, "lab", g)
		if e != nil || s.Active != "" {
			t.Fatalf("%s failed %v, active=%q", action, e, s.Active)
		}
		t.Logf("%s paused=%t generation=%d", action, s.Paused, s.Generation)
		return s
	}
	s := step("Status", 0)
	if stage == "pause" {
		if s.Paused || !step("Pause", s.Generation).Paused {
			t.Fatal("pause failed")
		}
		return
	}
	if !s.Paused || len(s.Events) == 0 || s.Events[0].Action != "Pause" || s.Events[0].Operator != "lab" {
		t.Fatal("lab pause missing after reboot")
	}
	for i := 0; i < 2; i++ {
		r := step("Startup", 0)
		if !r.Paused || r.Generation != s.Generation {
			t.Fatal("startup changed pause")
		}
	}
	if step("Resume", s.Generation).Paused {
		t.Fatal("resume failed")
	}
}
