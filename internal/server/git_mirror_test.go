package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/gitmirror"
	"github.com/hibouhq/hibou/internal/store"
	"github.com/hibouhq/hibou/internal/workerbudget"
)

func TestCanUseGitMirrorRequiresCacheBindingAndFullCommit(t *testing.T) {
	commit := strings.Repeat("a", 40)
	binding := &store.ForgeRepositoryTarget{Owner: "o", Name: "r", AccountID: "1", RepositoryID: "2"}
	s := &Server{}
	if s.canUseGitMirror(binding, commit) {
		t.Fatal("mirror used without a configured cache")
	}
	cache, err := gitmirror.New(filepath.Join(t.TempDir(), "mirror"))
	if err != nil {
		t.Fatal(err)
	}
	s.gitMirror = cache
	if !s.canUseGitMirror(binding, commit) || !s.canUseGitMirror(binding, strings.Repeat("b", 64)) {
		t.Fatal("verified binding with full commit rejected")
	}
	for name, tc := range map[string]struct {
		binding *store.ForgeRepositoryTarget
		commit  string
	}{
		"unbound":      {nil, commit},
		"no account":   {&store.ForgeRepositoryTarget{RepositoryID: "2"}, commit},
		"no repo id":   {&store.ForgeRepositoryTarget{AccountID: "1"}, commit},
		"empty commit": {binding, ""},
		"short commit": {binding, commit[:12]},
		"uppercase":    {binding, strings.Repeat("A", 40)},
		"expression":   {binding, "HEAD~1" + commit[:34]},
	} {
		if s.canUseGitMirror(tc.binding, tc.commit) {
			t.Errorf("%s: mirror accepted", name)
		}
	}
}

func TestGitMirrorKeySeparatesBindings(t *testing.T) {
	repo := &store.Repository{ID: uuid.New(), OrgID: uuid.New(), Provider: "github"}
	a := gitMirrorKey(repo, &store.ForgeRepositoryTarget{AccountID: "1", RepositoryID: "2"})
	b := gitMirrorKey(repo, &store.ForgeRepositoryTarget{AccountID: "1", RepositoryID: "3"})
	c := gitMirrorKey(repo, &store.ForgeRepositoryTarget{AccountID: "12", RepositoryID: ""})
	if a == b || a.Binding == c.Binding {
		t.Fatalf("bindings collide: %q %q %q", a.Binding, b.Binding, c.Binding)
	}
	if a.Organization != repo.OrgID || a.Repository != repo.ID {
		t.Fatalf("key = %+v", a)
	}
}

func BenchmarkWorkerMirrorReservation(b *testing.B) {
	root := filepath.Join(b.TempDir(), "mirror")
	cache, err := gitmirror.New(root)
	if err != nil {
		b.Fatal(err)
	}
	entry := filepath.Join(root, "entries", strings.Repeat("a", 64))
	if err := os.Mkdir(entry, 0700); err != nil {
		b.Fatal(err)
	}
	for i := range 1000 {
		if err := os.WriteFile(filepath.Join(entry, strconv.Itoa(i)), []byte("object"), 0600); err != nil {
			b.Fatal(err)
		}
	}
	s := &Server{gitMirror: cache, workerBudget: workerbudget.New(workerbudget.Limits{DiskBytes: 1 << 30}, cache.UsageBytes)}
	req := workerbudget.Request{DiskBytes: 1 << 20}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		release, err := s.reserveWorkerBudget(req)
		if err != nil {
			b.Fatal(err)
		}
		release()
	}
}
