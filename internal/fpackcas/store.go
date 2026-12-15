package fpackcas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"

	"github.com/hibouhq/hibou/internal/objstore"
)

const (
	DefaultMaxParallelTransfers = 4
	maxIndexBytes               = 4 << 20
)

var (
	ErrInvalidKey = errors.New("invalid fpack cache key")
	ErrNotFound   = errors.New("fpack object not found")
)

// ZeroDigest is the fallback digest segment when an older client omits engine
// or rulepack digests; tenant isolation (org_id, repo_id) still holds strictly.
var ZeroDigest = strings.Repeat("0", 64)

// ObjectKey builds the tenant-isolated objstore key for one .fpack blob.
// Every digest segment must be strictly 64 lowercase hex digits; zero
// user-controlled path segments are ever accepted.
func ObjectKey(orgID, repoID uuid.UUID, engineBlake3, rulepackBlake3, packDigest string) (string, error) {
	if orgID == uuid.Nil || repoID == uuid.Nil {
		return "", fmt.Errorf("%w: org_id and repo_id are required", ErrInvalidKey)
	}
	if !isHexDigest(engineBlake3) || !isHexDigest(rulepackBlake3) || !isHexDigest(packDigest) {
		return "", fmt.Errorf("%w: digests must be 64 lowercase hex digits", ErrInvalidKey)
	}
	return fmt.Sprintf("fpack/%s/%s/%s/%s/%s.fpack", orgID, repoID, engineBlake3, rulepackBlake3, packDigest), nil
}

func indexKey(orgID, repoID uuid.UUID, engineBlake3, rulepackBlake3 string) (string, error) {
	if orgID == uuid.Nil || repoID == uuid.Nil {
		return "", fmt.Errorf("%w: org_id and repo_id are required", ErrInvalidKey)
	}
	if !isHexDigest(engineBlake3) || !isHexDigest(rulepackBlake3) {
		return "", fmt.Errorf("%w: digests must be 64 lowercase hex digits", ErrInvalidKey)
	}
	return fmt.Sprintf("fpack/%s/%s/%s/%s/index.json", orgID, repoID, engineBlake3, rulepackBlake3), nil
}

type Store struct {
	backend objstore.Store
	sem     chan struct{}
	sf      singleflight.Group
	merges  sync.Map // index key -> completion channel for the current writer
}

func NewStore(backend objstore.Store) *Store {
	if backend == nil {
		return nil
	}
	return &Store{
		backend: backend,
		sem:     make(chan struct{}, DefaultMaxParallelTransfers),
	}
}

// Get fetches a verified .fpack from objstore, coalescing concurrent reads
// of the same tenant-scoped key via singleflight and bounding transfer concurrency.
func (s *Store) Get(ctx context.Context, key, expectedDigest string) ([]byte, error) {
	if s == nil || s.backend == nil {
		return nil, ErrNotFound
	}
	if !isHexDigest(expectedDigest) {
		return nil, fmt.Errorf("%w: invalid pack digest", ErrInvalidKey)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resCh := s.sf.DoChan(expectedDigest+key, func() (any, error) {
			data, err := s.download(ctx, key, expectedDigest)
			if err != nil && ctx.Err() != nil {
				// Signal that the initiating caller lost its own deadline.
				return nil, errCallerGone
			}
			return data, err
		})
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-resCh:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if errors.Is(res.Err, errCallerGone) {
				continue
			}
			if res.Err != nil {
				return nil, res.Err
			}
			data := res.Val.([]byte)
			if res.Shared {
				return bytes.Clone(data), nil
			}
			return data, nil
		}
	}
}

var errCallerGone = errors.New("initiating download caller canceled")

func (s *Store) download(ctx context.Context, key, expectedDigest string) ([]byte, error) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	reader, err := s.backend.Get(ctx, key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || strings.Contains(strings.ToLower(err.Error()), "not found") || strings.Contains(strings.ToLower(err.Error()), "no such key") {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer reader.Close()
	data, err := readBoundedPack(reader)
	if err != nil {
		return nil, err
	}
	if err := VerifyPack(data, expectedDigest); err != nil {
		return nil, err
	}
	return data, nil
}

// Put streams up to MaxPackBytes+1 from r, verifies digest + FPK1 structure,
// and stores the verified bytes under key.
func (s *Store) Put(ctx context.Context, key, expectedDigest string, r io.Reader) (string, error) {
	if s == nil || s.backend == nil {
		return "", errors.New("objstore unavailable")
	}
	// Bound buffering and verification as well as network I/O.
	if err := ctx.Err(); err != nil {
		return "", err
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	data, err := readBoundedPack(r)
	if err != nil {
		return "", err
	}
	if err := VerifyPack(data, expectedDigest); err != nil {
		return "", err
	}
	digest := expectedDigest
	if digest == "" {
		digest = PackDigestHex(data)
	}

	if exists, err := s.backend.Exists(ctx, key); err == nil && exists {
		return digest, nil
	}
	if err := s.backend.Put(ctx, key, bytes.NewReader(data), "application/octet-stream"); err != nil {
		return "", err
	}
	return digest, nil
}

func readBoundedPack(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxPackBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxPackBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrPackTooLarge, MaxPackBytes)
	}
	return data, nil
}

type cacheIndex struct {
	Packs []string `json:"packs"`
}

// HydrateDir populates cacheDir/packs/<hex[:2]>/<hex>.fpack from objstore
// for the given tenant + (engine, rulepack) namespace. Missing entries are
// treated as a cache miss (nil error).
func (s *Store) HydrateDir(ctx context.Context, orgID, repoID uuid.UUID, engineBlake3, rulepackBlake3, cacheDir string) error {
	if s == nil || s.backend == nil {
		return nil
	}
	idxKey, err := indexKey(orgID, repoID, engineBlake3, rulepackBlake3)
	if err != nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	digests, err := s.loadIndex(ctx, idxKey)
	<-s.sem
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, digest := range digests {
		if err := ctx.Err(); err != nil {
			return err
		}
		key, err := ObjectKey(orgID, repoID, engineBlake3, rulepackBlake3, digest)
		if err != nil {
			continue
		}
		pack, err := s.Get(ctx, key, digest)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		dstDir := filepath.Join(cacheDir, "packs", digest[:2])
		if err := os.MkdirAll(dstDir, 0o700); err != nil {
			return err
		}
		dstFile := filepath.Join(dstDir, digest+".fpack")
		if err := os.WriteFile(dstFile, pack, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// PersistDir verifies and uploads all .fpack blobs in cacheDir/packs/ into the
// tenant's objstore namespace and updates the namespace index.
func (s *Store) PersistDir(ctx context.Context, orgID, repoID uuid.UUID, engineBlake3, rulepackBlake3, cacheDir string) error {
	if s == nil || s.backend == nil {
		return nil
	}
	idxKey, err := indexKey(orgID, repoID, engineBlake3, rulepackBlake3)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	packsDir := filepath.Join(cacheDir, "packs")
	buckets, err := os.ReadDir(packsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var uploaded []string
	for _, bucket := range buckets {
		if !bucket.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(packsDir, bucket.Name()))
		if err != nil {
			return err
		}
		for _, f := range files {
			if err := ctx.Err(); err != nil {
				return err
			}
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".fpack") {
				continue
			}
			digest := strings.TrimSuffix(f.Name(), ".fpack")
			if !isHexDigest(digest) {
				continue
			}
			key, err := ObjectKey(orgID, repoID, engineBlake3, rulepackBlake3, digest)
			if err != nil {
				continue
			}
			file, err := os.Open(filepath.Join(packsDir, bucket.Name(), f.Name()))
			if err != nil {
				return err
			}
			_, putErr := s.Put(ctx, key, digest, file)
			_ = file.Close()
			if putErr != nil {
				return putErr
			}
			uploaded = append(uploaded, digest)
		}
	}
	if len(uploaded) > 0 {
		return s.mergeIndex(ctx, idxKey, uploaded)
	}
	return nil
}

func (s *Store) loadIndex(ctx context.Context, idxKey string) ([]string, error) {
	r, err := s.backend.Get(ctx, idxKey)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	raw, err := io.ReadAll(io.LimitReader(r, maxIndexBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxIndexBytes {
		return nil, fmt.Errorf("pack index exceeds %d bytes", maxIndexBytes)
	}
	var idx cacheIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, err
	}
	return idx.Packs, nil
}

func (s *Store) mergeIndex(ctx context.Context, idxKey string, added []string) error {
	// Serialize read-modify-write per namespace in this process. Unrelated
	// repositories must not wait behind a slow object-store request.
	done := make(chan struct{})
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		other, busy := s.merges.LoadOrStore(idxKey, done)
		if !busy {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-other.(chan struct{}):
		}
	}
	defer func() {
		s.merges.Delete(idxKey)
		close(done)
	}()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	existing, err := s.loadIndex(ctx, idxKey)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	set := make(map[string]struct{}, len(existing)+len(added))
	for _, d := range existing {
		if isHexDigest(d) {
			set[d] = struct{}{}
		}
	}
	previousCount := len(set)
	for _, d := range added {
		if isHexDigest(d) {
			set[d] = struct{}{}
		}
	}
	if len(set) == previousCount {
		return nil
	}
	merged := make([]string, 0, len(set))
	for d := range set {
		merged = append(merged, d)
	}
	sort.Strings(merged)
	raw, err := json.Marshal(cacheIndex{Packs: merged})
	if err != nil {
		return err
	}
	if len(raw) > maxIndexBytes {
		return fmt.Errorf("pack index exceeds %d bytes", maxIndexBytes)
	}
	return s.backend.Put(ctx, idxKey, bytes.NewReader(raw), "application/json")
}
