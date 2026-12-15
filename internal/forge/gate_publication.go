package forge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/store"
)

// Include the configured writer, never credentials. Rotation to a different
// application must go through ownership discovery even for identical output.
func publicationIdentity(provider Provider) any {
	switch p := provider.(type) {
	case *GitHub:
		return []any{p.apiURL, p.clientID, p.appID}
	case *GitLab:
		return []any{p.apiURL, p.clientID}
	case *Forgejo:
		return []any{p.apiURL, p.clientID}
	default:
		return provider.ID()
	}
}

func publicationDigest(payload any) (string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (a *GatePublisher) publishSurface(ctx context.Context, g *gateContext, surface, destination string, payload any, send func(context.Context) (string, error)) (string, error) {
	if a.activation == nil {
		return send(ctx)
	}
	run, ok := ctx.Value(reportingKey{}).(reportingRun)
	if !ok || run.repo != g.repo.ID {
		return "", errors.New("missing PR reporting generation")
	}
	digest, err := publicationDigest([]any{"gate-v1", g.repo.Provider, g.repo.ProviderID, g.owner, g.name, publicationIdentity(g.provider), run.state.Generation, payload})
	if err != nil {
		return "", err
	}
	key := store.GatePublication{RepoID: g.repo.ID, RefID: g.prRef.ID, HeadSHA: g.snapshot.CommitSha, Generation: run.state.Generation,
		Provider: g.repo.Provider, Surface: surface, Destination: destination, Digest: digest}
	wait, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for delay := 50 * time.Millisecond; ; delay = min(delay*2, time.Second) {
		claim, err := a.activation.ClaimGatePublication(wait, key)
		if err != nil {
			return "", err
		}
		if claim.Fresh {
			return claim.ExternalID, nil
		}
		if claim.Lease == uuid.Nil {
			select {
			case <-wait.Done():
				return "", wait.Err()
			case <-time.After(delay):
				continue
			}
		}
		// Leave time for the acknowledgement before the one-minute lease expires.
		posting, stop := context.WithTimeout(ctx, 45*time.Second)
		var id string
		if a.currentHead(posting, g.prRef, g.snapshot.CommitSha) {
			id, err = send(posting)
		} else {
			err = errors.New("PR head no longer eligible for publication")
		}
		stop()
		finish, done := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer done()
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.RetryAt.After(time.Now()) {
			err = errors.Join(err, a.activation.DeferForgeProvider(finish, key.Provider, apiErr.RetryAt))
		}
		return id, errors.Join(err, a.activation.FinishGatePublication(finish, key, claim.Lease, id, err == nil))
	}
}
