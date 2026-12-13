package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	SASTModeAuto     = "auto"
	SASTModeWorker   = "worker"
	SASTModeCI       = "ci"
	SASTModeDisabled = "disabled"

	ProducerSourceWorker = "worker_source"
	ProducerSourceCI     = "ci_build"

	GatePhaseScanning      = "scanning"
	GatePhaseDiscoveringCI = "discovering_ci"
	GatePhaseWaitingForCI  = "waiting_for_ci"
	GatePhaseEvaluating    = "evaluating"
	GatePhasePublished     = "published"
)

var (
	ErrInvalidSASTMode  = errors.New("sast_mode must be auto, worker, ci, or disabled")
	ErrSASTPolicyLocked = errors.New("organization policy locks sast_mode against downgrade")
)

const ciActivityFreshWindow = 7 * 24 * time.Hour

type OrgSASTPolicy struct {
	DefaultMode string `json:"sast_mode_default"`
	Locked      bool   `json:"sast_mode_locked"`
}

type RepoSASTPolicy struct {
	Mode            string     `json:"sast_mode"`
	EffectiveMode   string     `json:"effective_mode"`
	OrgDefault      string     `json:"org_default"`
	OrgLocked       bool       `json:"org_locked"`
	CILastDefaultAt *time.Time `json:"ci_last_default_at,omitempty"`
	CILastPRAt      *time.Time `json:"ci_last_pr_at,omitempty"`
	WorkerResumedAt *time.Time `json:"worker_resumed_at,omitempty"`
	CIPausedDefault bool       `json:"ci_paused_default"`
	CIPausedPR      bool       `json:"ci_paused_pr"`
	CIStaleDefault  bool       `json:"ci_stale_default"`
	CIStalePR       bool       `json:"ci_stale_pr"`
}

type PRGateState struct {
	RepoID               uuid.UUID  `json:"repo_id"`
	RefName              string     `json:"ref_name"`
	HeadSHA              string     `json:"head_sha"`
	State                string     `json:"state"`
	FirstObservedAt      time.Time  `json:"first_observed_at"`
	DiscoveryDeadlineAt  *time.Time `json:"discovery_deadline_at,omitempty"`
	BuildDeadlineAt      *time.Time `json:"build_deadline_at,omitempty"`
	SelectedBuildRunID   *string    `json:"selected_build_run_id,omitempty"`
	SelectedBuildAttempt *int32     `json:"selected_build_attempt,omitempty"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

func ValidSASTMode(mode string) bool {
	switch mode {
	case SASTModeAuto, SASTModeWorker, SASTModeCI, SASTModeDisabled:
		return true
	}
	return false
}

func sastModeRank(mode string) int {
	switch mode {
	case SASTModeWorker:
		return 3
	case SASTModeAuto:
		return 2
	case SASTModeCI:
		return 1
	default:
		return 0
	}
}

func EffectiveSASTMode(repoMode, orgDefault string, orgLocked bool) string {
	if !ValidSASTMode(orgDefault) {
		orgDefault = SASTModeAuto
	}
	if !ValidSASTMode(repoMode) {
		repoMode = SASTModeAuto
	}
	if orgLocked {
		if orgDefault == SASTModeDisabled {
			return SASTModeDisabled
		}
		if sastModeRank(repoMode) < sastModeRank(orgDefault) {
			return orgDefault
		}
	}
	if repoMode == SASTModeAuto && orgDefault != SASTModeAuto {
		return orgDefault
	}
	return repoMode
}

func (q *Queries) GetOrgSASTPolicy(ctx context.Context, orgID uuid.UUID) (OrgSASTPolicy, error) {
	var p OrgSASTPolicy
	err := q.rawDB().QueryRowContext(ctx, `SELECT sast_mode_default, sast_mode_locked FROM organizations WHERE id = $1`, orgID).Scan(&p.DefaultMode, &p.Locked)
	return p, err
}

func (q *Queries) SetOrgSASTPolicy(ctx context.Context, orgID uuid.UUID, defaultMode string, locked bool) (OrgSASTPolicy, error) {
	if !ValidSASTMode(defaultMode) {
		return OrgSASTPolicy{}, ErrInvalidSASTMode
	}
	var p OrgSASTPolicy
	err := q.rawDB().QueryRowContext(ctx, `
UPDATE organizations SET sast_mode_default = $2, sast_mode_locked = $3
WHERE id = $1
RETURNING sast_mode_default, sast_mode_locked`, orgID, defaultMode, locked).Scan(&p.DefaultMode, &p.Locked)
	return p, err
}

func (q *Queries) GetRepoSASTPolicy(ctx context.Context, repoID uuid.UUID) (RepoSASTPolicy, error) {
	var p RepoSASTPolicy
	var ciDef, ciPR, resumed sql.NullTime
	err := q.rawDB().QueryRowContext(ctx, `
SELECT r.sast_mode, o.sast_mode_default, o.sast_mode_locked,
       r.sast_ci_last_default_at, r.sast_ci_last_pr_at, r.sast_worker_resumed_at
FROM repositories r
JOIN organizations o ON o.id = r.org_id
WHERE r.id = $1`, repoID).Scan(&p.Mode, &p.OrgDefault, &p.OrgLocked, &ciDef, &ciPR, &resumed)
	if err != nil {
		return p, err
	}
	p.EffectiveMode = EffectiveSASTMode(p.Mode, p.OrgDefault, p.OrgLocked)
	if ciDef.Valid {
		t := ciDef.Time
		p.CILastDefaultAt = &t
	}
	if ciPR.Valid {
		t := ciPR.Time
		p.CILastPRAt = &t
	}
	if resumed.Valid {
		t := resumed.Time
		p.WorkerResumedAt = &t
	}
	now := time.Now()
	if p.EffectiveMode == SASTModeAuto {
		if p.CILastDefaultAt != nil && (p.WorkerResumedAt == nil || p.WorkerResumedAt.Before(*p.CILastDefaultAt)) {
			if now.Sub(*p.CILastDefaultAt) <= ciActivityFreshWindow {
				p.CIPausedDefault = true
			} else {
				p.CIStaleDefault = true
			}
		}
		if p.CILastPRAt != nil && (p.WorkerResumedAt == nil || p.WorkerResumedAt.Before(*p.CILastPRAt)) {
			if now.Sub(*p.CILastPRAt) <= ciActivityFreshWindow {
				p.CIPausedPR = true
			} else {
				p.CIStalePR = true
			}
		}
	}
	return p, nil
}

func (q *Queries) SetRepoSASTMode(ctx context.Context, repoID uuid.UUID, mode string) (RepoSASTPolicy, error) {
	if !ValidSASTMode(mode) {
		return RepoSASTPolicy{}, ErrInvalidSASTMode
	}
	current, err := q.GetRepoSASTPolicy(ctx, repoID)
	if err != nil {
		return RepoSASTPolicy{}, err
	}
	if current.OrgLocked {
		if current.OrgDefault == SASTModeDisabled && mode != SASTModeDisabled {
			return RepoSASTPolicy{}, fmt.Errorf("%w: locked to disabled", ErrSASTPolicyLocked)
		}
		if sastModeRank(mode) < sastModeRank(current.OrgDefault) {
			return RepoSASTPolicy{}, fmt.Errorf("%w: locked floor is %s", ErrSASTPolicyLocked, current.OrgDefault)
		}
	}
	if _, err := q.rawDB().ExecContext(ctx, `UPDATE repositories SET sast_mode = $2 WHERE id = $1`, repoID, mode); err != nil {
		return RepoSASTPolicy{}, err
	}
	return q.GetRepoSASTPolicy(ctx, repoID)
}

func (q *Queries) RecordFouineCIActivity(ctx context.Context, repoID uuid.UUID, isPR bool, at time.Time) error {
	col := "sast_ci_last_default_at"
	if isPR {
		col = "sast_ci_last_pr_at"
	}
	_, err := q.rawDB().ExecContext(ctx, fmt.Sprintf(`
UPDATE repositories SET %s = GREATEST(COALESCE(%s, $2), $2) WHERE id = $1`, col, col), repoID, at)
	return err
}

func (q *Queries) ResumeRepoSASTWorker(ctx context.Context, repoID uuid.UUID, at time.Time) (RepoSASTPolicy, error) {
	if _, err := q.rawDB().ExecContext(ctx, `UPDATE repositories SET sast_worker_resumed_at = $2 WHERE id = $1`, repoID, at); err != nil {
		return RepoSASTPolicy{}, err
	}
	return q.GetRepoSASTPolicy(ctx, repoID)
}

func (q *Queries) SetProducerRunSourceMetadata(ctx context.Context, snapshotID uuid.UUID, producer, sourceKind string, buildRunID *string, buildAttempt *int32) error {
	if sourceKind != ProducerSourceWorker && sourceKind != ProducerSourceCI {
		return fmt.Errorf("invalid producer source_kind %q", sourceKind)
	}
	var runID sql.NullString
	if buildRunID != nil && strings.TrimSpace(*buildRunID) != "" {
		runID = sql.NullString{String: strings.TrimSpace(*buildRunID), Valid: true}
	}
	var attempt sql.NullInt32
	if buildAttempt != nil {
		attempt = sql.NullInt32{Int32: *buildAttempt, Valid: true}
	}
	_, err := q.rawDB().ExecContext(ctx, `
UPDATE producer_runs
SET source_kind = $3,
    build_run_id = COALESCE($4, build_run_id),
    build_attempt = COALESCE($5, build_attempt)
WHERE snapshot_id = $1 AND producer = $2`, snapshotID, producer, sourceKind, runID, attempt)
	return err
}

type ProducerRunSourceMeta struct {
	Producer     string
	SourceKind   string
	BuildRunID   string
	BuildAttempt int32
}

func (q *Queries) ListProducerRunSourceMeta(ctx context.Context, snapshotID uuid.UUID) (map[string]ProducerRunSourceMeta, error) {
	rows, err := q.rawDB().QueryContext(ctx, `
SELECT producer, source_kind, COALESCE(build_run_id, ''), COALESCE(build_attempt, 0)
FROM producer_runs
WHERE snapshot_id = $1`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]ProducerRunSourceMeta)
	for rows.Next() {
		var m ProducerRunSourceMeta
		if err := rows.Scan(&m.Producer, &m.SourceKind, &m.BuildRunID, &m.BuildAttempt); err != nil {
			return nil, err
		}
		out[m.Producer] = m
	}
	return out, rows.Err()
}

func (q *Queries) RepoHasPRUploadActivity(ctx context.Context, repoID uuid.UUID) (bool, error) {
	var has bool
	err := q.rawDB().QueryRowContext(ctx, `
SELECT EXISTS (
	SELECT 1 FROM snapshots s
	JOIN refs r ON r.id = s.ref_id
	WHERE r.repo_id = $1 AND r.ref_type = 'pull_request' AND s.received_uploads > 0
)`, repoID).Scan(&has)
	return has, err
}

func (q *Queries) GetPRGateState(ctx context.Context, repoID uuid.UUID, refName string) (*PRGateState, error) {
	var st PRGateState
	var disc, bld sql.NullTime
	var runID sql.NullString
	var attempt sql.NullInt32
	err := q.rawDB().QueryRowContext(ctx, `
SELECT repo_id, ref_name, head_sha, state, first_observed_at, discovery_deadline_at, build_deadline_at, selected_build_run_id, selected_build_attempt, updated_at
FROM pr_gate_states
WHERE repo_id = $1 AND ref_name = $2`, repoID, refName).Scan(
		&st.RepoID, &st.RefName, &st.HeadSHA, &st.State, &st.FirstObservedAt,
		&disc, &bld, &runID, &attempt, &st.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if disc.Valid {
		t := disc.Time
		st.DiscoveryDeadlineAt = &t
	}
	if bld.Valid {
		t := bld.Time
		st.BuildDeadlineAt = &t
	}
	if runID.Valid {
		s := runID.String
		st.SelectedBuildRunID = &s
	}
	if attempt.Valid {
		a := attempt.Int32
		st.SelectedBuildAttempt = &a
	}
	return &st, nil
}

func (q *Queries) UpsertPRGateState(ctx context.Context, st PRGateState) (*PRGateState, error) {
	var disc, bld sql.NullTime
	if st.DiscoveryDeadlineAt != nil {
		disc = sql.NullTime{Time: *st.DiscoveryDeadlineAt, Valid: true}
	}
	if st.BuildDeadlineAt != nil {
		bld = sql.NullTime{Time: *st.BuildDeadlineAt, Valid: true}
	}
	var runID sql.NullString
	if st.SelectedBuildRunID != nil && *st.SelectedBuildRunID != "" {
		runID = sql.NullString{String: *st.SelectedBuildRunID, Valid: true}
	}
	var attempt sql.NullInt32
	if st.SelectedBuildAttempt != nil {
		attempt = sql.NullInt32{Int32: *st.SelectedBuildAttempt, Valid: true}
	}
	if st.FirstObservedAt.IsZero() {
		st.FirstObservedAt = time.Now()
	}
	_, err := q.rawDB().ExecContext(ctx, `
INSERT INTO pr_gate_states (repo_id, ref_name, head_sha, state, first_observed_at, discovery_deadline_at, build_deadline_at, selected_build_run_id, selected_build_attempt, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
ON CONFLICT (repo_id, ref_name) DO UPDATE
SET head_sha = EXCLUDED.head_sha,
    state = EXCLUDED.state,
    first_observed_at = CASE WHEN pr_gate_states.head_sha = EXCLUDED.head_sha THEN pr_gate_states.first_observed_at ELSE EXCLUDED.first_observed_at END,
    discovery_deadline_at = EXCLUDED.discovery_deadline_at,
    build_deadline_at = EXCLUDED.build_deadline_at,
    selected_build_run_id = COALESCE(EXCLUDED.selected_build_run_id, pr_gate_states.selected_build_run_id),
    selected_build_attempt = COALESCE(EXCLUDED.selected_build_attempt, pr_gate_states.selected_build_attempt),
    updated_at = now()`,
		st.RepoID, st.RefName, st.HeadSHA, st.State, st.FirstObservedAt, disc, bld, runID, attempt)
	if err != nil {
		return nil, err
	}
	return q.GetPRGateState(ctx, st.RepoID, st.RefName)
}
