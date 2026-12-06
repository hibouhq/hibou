package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/provider/openssf/scorecard"
	"github.com/hibouhq/hibou/internal/store"
)

func TestScorecardForSignalStates(t *testing.T) {
	t.Parallel()

	srv := &Server{}
	srv.cfg.OpenSSF.Scorecard.Enabled = false
	if got := srv.scorecardForSignal("https://github.com/expressjs/express", nil); got != nil {
		t.Fatalf("disabled Scorecard returned %#v, want nil", got)
	}

	srv.cfg.OpenSSF.Scorecard.Enabled = true
	if got := srv.scorecardForSignal("", nil); got == nil || got.Status != "unknown_source" {
		t.Fatalf("empty source_repo = %#v, want unknown_source", got)
	}
	if got := srv.scorecardForSignal("https://gitlab.com/acme/lib", nil); got == nil || got.Status != "unsupported_host" {
		t.Fatalf("gitlab source_repo = %#v, want unsupported_host", got)
	}
	if got := srv.scorecardForSignal("https://github.com/expressjs/express", map[string]store.ProjectScorecard{}); got == nil || got.Status != "pending" || got.ProjectKey != "github.com/expressjs/express" {
		t.Fatalf("uncached github source_repo = %#v, want pending with project_key", got)
	}
}

func TestHandleGetOrgScorecardValidationHistoryAndDetailsCache(t *testing.T) {
	t.Parallel()

	projectKey := "github.com/hibou-test/proj-" + uuid.NewString()[:8]
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		_, _ = w.Write([]byte(`{
			"date":"2026-12-05T01:38:56Z",
			"repo":{"name":"` + projectKey + `","commit":"abc1234"},
			"scorecard":{"version":"v5.1.1"},
			"score":8.6,
			"checks":[
				{"name":"Maintained","score":10,"reason":"30 commits","details":["Info: active"]},
				{"name":"Token-Permissions","score":0,"reason":"top-level write","details":["Warn: write-all at .github/workflows/ci.yml:1"]}
			]
		}`))
	}))
	defer upstream.Close()

	srv, org, _, member := newDiscoveryTestServer(t)
	srv.cfg.OpenSSF.Scorecard.Enabled = true
	srv.cfg.OpenSSF.Scorecard.URL = upstream.URL

	// 400 for missing or non-GitHub project_key
	badReq := newOrgRequest(t, member, http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/scorecards?project_key=https://gitlab.com/a/b", "github", org.Slug)
	badRec := httptest.NewRecorder()
	srv.handleGetOrgScorecard(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid project_key status = %d, want 400", badRec.Code)
	}

	// 404 when the project is not in project_scorecards (blocks arbitrary SSRF lookups)
	missingReq := newOrgRequest(t, member, http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/scorecards?project_key="+projectKey+"&include_details=true", "github", org.Slug)
	missingRec := httptest.NewRecorder()
	srv.handleGetOrgScorecard(missingRec, missingReq)
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("uncached project_key status = %d, want 404", missingRec.Code)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream called %d times for uncached project, want 0", upstreamCalls.Load())
	}

	ctx := t.Context()
	firstScoreAt := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	secondScoreAt := time.Date(2026, time.December, 5, 1, 38, 56, 0, time.UTC)
	if err := srv.queries.UpsertProjectScorecard(ctx, scorecard.Result{
		ProjectKey:       projectKey,
		Score:            7.9,
		ScoredCommit:     "0001111",
		ScorecardVersion: "v5.1.0",
		ScoredAt:         firstScoreAt,
		Checks:           []scorecard.Check{{Name: "Maintained", Score: 8, Reason: "active"}},
	}, "ok", secondScoreAt.Add(7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := srv.queries.UpsertProjectScorecard(ctx, scorecard.Result{
		ProjectKey:       projectKey,
		Score:            8.6,
		ScoredCommit:     "abc1234",
		ScorecardVersion: "v5.1.1",
		ScoredAt:         secondScoreAt,
		Checks:           []scorecard.Check{{Name: "Maintained", Score: 10, Reason: "30 commits"}, {Name: "Token-Permissions", Score: 0, Reason: "top-level write"}},
	}, "ok", secondScoreAt.Add(7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// First request with include_details=true fetches once and caches
	req1 := newOrgRequest(t, member, http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/scorecards?project_key="+projectKey+"&include_details=true", "github", org.Slug)
	rec1 := httptest.NewRecorder()
	srv.handleGetOrgScorecard(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec1.Code, rec1.Body.String())
	}
	var body1 struct {
		Data scorecardProjectDetailResponse `json:"data"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &body1); err != nil {
		t.Fatal(err)
	}
	if body1.Data.Summary == nil || body1.Data.Summary.ProjectKey != projectKey {
		t.Fatalf("unexpected summary: %#v", body1.Data.Summary)
	}
	if len(body1.Data.History) != 2 {
		t.Fatalf("history len = %d, want 2", len(body1.Data.History))
	}
	if len(body1.Data.Details["Token-Permissions"]) != 1 {
		t.Fatalf("details = %#v, want Token-Permissions detail", body1.Data.Details)
	}

	// Second request hits the 600s cache
	req2 := newOrgRequest(t, member, http.MethodGet, "/api/v1/orgs/github/"+org.Slug+"/scorecards?project_key="+projectKey+"&include_details=true", "github", org.Slug)
	rec2 := httptest.NewRecorder()
	srv.handleGetOrgScorecard(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second status = %d", rec2.Code)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1 (cached)", upstreamCalls.Load())
	}
}
