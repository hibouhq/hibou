package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/hibouhq/hibou/internal/config"
)

func TestForgeDeliveryLockDiscardsUncertainAcquisitionAndUnlock(t *testing.T) {
	for _, acquireFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "unlock ownership lost", true: "acquisition response lost"}[acquireFails], func(t *testing.T) {
			db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherEqual))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			s := &Server{db: db, cfg: config.Config{Forges: []config.ForgeConfig{{ID: "test", EventMode: "poll"}}}, log: zerolog.Nop()}
			acquire := mock.ExpectExec("SELECT pg_advisory_lock(hashtextextended($1,0))").WithArgs("forge-delivery:test")
			if acquireFails {
				acquire.WillReturnError(errors.New("response lost"))
			} else {
				acquire.WillReturnResult(sqlmock.NewResult(0, 1))
				mock.ExpectQuery("SELECT pg_advisory_unlock(hashtextextended($1,0))").WithArgs("forge-delivery:test").
					WillReturnRows(sqlmock.NewRows([]string{"released"}).AddRow(false))
			}
			mock.ExpectClose()
			release, err := s.lockForgeDelivery(context.Background(), "test", false)
			if acquireFails {
				if err == nil {
					t.Fatal("ambiguous acquisition succeeded")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				release()
			}
			if db.Stats().OpenConnections != 0 {
				t.Fatal("uncertain provider lock returned to the pool")
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestForgeDeliveryLockWaitIsBounded(t *testing.T) {
	s, repo, _ := newReconciliationFixture(t)
	release, err := s.lockForgeDelivery(context.Background(), repo.Provider, true)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	started := time.Now()
	second, err := s.lockForgeDelivery(context.Background(), repo.Provider, false)
	if err == nil {
		second()
		t.Fatal("contending delivery acquired the provider lock")
	}
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > forgeDeliveryLockTimeout+2*time.Second {
		t.Fatalf("provider lock wait was not bounded: %v elapsed=%s", err, time.Since(started))
	}
}

func TestForgeDeliveryLockReleasesAfterCallerCancellation(t *testing.T) {
	s, repo, _ := newReconciliationFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	release, err := s.lockForgeDelivery(ctx, repo.Provider, true)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	release()
	next, err := s.lockForgeDelivery(context.Background(), repo.Provider, true)
	if err != nil {
		t.Fatalf("cancelled caller left the provider locked: %v", err)
	}
	next()
}

// A provider another replica is working on is skipped before anything is
// claimed: the due job is left untouched (no attempt counted, no failed run,
// no push-back) and is picked up as soon as the lock is free.
func TestForgePollingDoesNotClaimWhileProviderIsBusy(t *testing.T) {
	s, repo, _ := newReconciliationFixture(t)
	ctx := context.Background()
	release, err := s.lockForgeDelivery(ctx, repo.Provider, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.queries.EnsureForgeReconciliation(ctx, repo.Provider, "busy", "refs", uuid.NullUUID{UUID: repo.ID, Valid: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE forge_reconciliation SET next_due_at=now()-interval '1 second' WHERE provider=$1`, repo.Provider); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	job, unlock := s.claimForgeReconciliation(ctx, []string{repo.Provider})
	if job != nil {
		unlock()
		release()
		t.Fatalf("claimed %s/%s while another connection holds the provider lock", job.Scope, job.Kind)
	}
	if time.Since(started) > 2*time.Second {
		release()
		t.Fatal("polling waited on a busy provider lock")
	}
	var attempts, runs int
	var lastError string
	if err := s.db.QueryRow(`SELECT attempts, last_error FROM forge_reconciliation WHERE provider=$1 AND scope='busy'`, repo.Provider).Scan(&attempts, &lastError); err != nil {
		release()
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT count(*) FROM forge_reconciliation_runs r JOIN forge_reconciliation j ON j.id=r.job_id WHERE j.provider=$1`, repo.Provider).Scan(&runs); err != nil {
		release()
		t.Fatal(err)
	}
	if attempts != 0 || lastError != "" || runs != 0 {
		release()
		t.Fatalf("a busy provider must leave the job untouched: attempts=%d last_error=%q runs=%d", attempts, lastError, runs)
	}

	release()
	job, unlock = s.claimForgeReconciliation(ctx, []string{repo.Provider})
	if job == nil {
		t.Fatal("the due job must be claimed once the provider lock is free")
	}
	// The claim holds the provider lock until its unlock is called.
	if second, err := s.lockForgeDelivery(ctx, repo.Provider, true); err == nil {
		second()
		unlock()
		t.Fatal("the claim does not hold the provider lock")
	}
	unlock()
	again, err := s.lockForgeDelivery(ctx, repo.Provider, true)
	if err != nil {
		t.Fatalf("unlock did not release the provider lock: %v", err)
	}
	again()
}
