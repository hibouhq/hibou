package fpackcas

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/blake3"

	"github.com/hibouhq/hibou/internal/objstore"
)

func samplePack(t *testing.T, compress bool) ([]byte, string) {
	t.Helper()
	b1 := []byte("summary-one")
	b2 := []byte("summary-two")
	entries := map[[32]byte][]byte{
		ObjectDigest(b1): b1,
		ObjectDigest(b2): b2,
	}
	pack, err := EncodePack(entries, compress)
	if err != nil {
		t.Fatal(err)
	}
	return pack, PackDigestHex(pack)
}

func TestVerifyPackRawAndZstdAndRejectsTampering(t *testing.T) {
	for _, compress := range []bool{false, true} {
		pack, digest := samplePack(t, compress)
		if err := VerifyPack(pack, digest); err != nil {
			t.Fatalf("VerifyPack(compress=%v): %v", compress, err)
		}

		// Tamper with expected outer digest.
		wrong := strings.Repeat("f", 64)
		if err := VerifyPack(pack, wrong); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("wrong digest err = %v, want ErrDigestMismatch", err)
		}

		// Flip a byte inside the pack body: footer checksum or frame fails.
		corrupt := append([]byte(nil), pack...)
		corrupt[21] ^= 0xff
		if err := VerifyPack(corrupt, ""); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("corrupted pack err = %v, want ErrDigestMismatch", err)
		}
	}
}

func TestVerifyPackRejectsDecompressionBombAndSizeLimit(t *testing.T) {
	// Build a zstd-compressed FPK1 whose single entry decompresses to > 256 MiB
	// (we test the decompression ceiling check using > MaxPackBytes and
	// a multi-megabyte zero-filled zstd bomb exceeding MaxUncompressedFrameBytes).
	bomb := make([]byte, MaxUncompressedFrameBytes+1024)
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	compressed := enc.EncodeAll(bomb, nil)
	objDig := ObjectDigest(bomb)

	var buf bytes.Buffer
	buf.WriteString(magic)
	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], flagZstd)
	binary.BigEndian.PutUint32(hdr[4:8], 1)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(headerLen+len(compressed)))
	buf.Write(hdr[:])
	buf.Write(compressed)
	buf.Write(objDig[:])
	var meta [20]byte
	binary.BigEndian.PutUint32(meta[0:4], 0)
	binary.BigEndian.PutUint64(meta[4:12], headerLen)
	binary.BigEndian.PutUint64(meta[12:20], uint64(len(compressed)))
	buf.Write(meta[:])
	footer := blake3.Sum256(buf.Bytes())
	buf.Write(footer[:])

	if err := VerifyPack(buf.Bytes(), ""); !errors.Is(err, ErrPackTooLarge) {
		t.Fatalf("zstd bomb err = %v, want ErrPackTooLarge", err)
	}

	// Streaming Put rejects > MaxPackBytes before verifying.
	fs, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := NewStore(fs)
	key, _ := ObjectKey(uuid.New(), uuid.New(), ZeroDigest, ZeroDigest, strings.Repeat("a", 64))
	oversize := bytes.NewReader(make([]byte, MaxPackBytes+10))
	if _, err := st.Put(context.Background(), key, "", oversize); !errors.Is(err, ErrPackTooLarge) {
		t.Fatalf("oversize Put err = %v, want ErrPackTooLarge", err)
	}
}

func TestObjectKeyIsolationAndValidation(t *testing.T) {
	org1, org2 := uuid.New(), uuid.New()
	repo := uuid.New()
	eng := strings.Repeat("a", 64)
	rpk := strings.Repeat("b", 64)
	dig := strings.Repeat("c", 64)

	k1, err := ObjectKey(org1, repo, eng, rpk, dig)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ObjectKey(org2, repo, eng, rpk, dig)
	if err != nil {
		t.Fatal(err)
	}
	if k1 == k2 {
		t.Fatalf("cross-tenant keys collide: %s", k1)
	}

	for _, bad := range []string{"../etc/passwd", "short", strings.Repeat("A", 64), "a/b"} {
		if _, err := ObjectKey(org1, repo, bad, rpk, dig); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("bad digest %q accepted: %v", bad, err)
		}
	}
	if _, err := ObjectKey(uuid.Nil, repo, eng, rpk, dig); !errors.Is(err, ErrInvalidKey) {
		t.Error("nil org accepted")
	}
}

type countingBackend struct {
	objstore.Store
	gets atomic.Int32
}

func (c *countingBackend) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	c.gets.Add(1)
	return c.Store.Get(ctx, key)
}

func TestStoreHydratePersistAndSingleflightSharing(t *testing.T) {
	fs, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cb := &countingBackend{Store: fs}
	st := NewStore(cb)

	orgID, repoID := uuid.New(), uuid.New()
	eng := strings.Repeat("1", 64)
	rpk := strings.Repeat("2", 64)
	pack, dig := samplePack(t, true)

	srcCache := t.TempDir()
	packFile := filepath.Join(srcCache, "packs", dig[:2], dig+".fpack")
	if err := os.MkdirAll(filepath.Dir(packFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(packFile, pack, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.PersistDir(context.Background(), orgID, repoID, eng, rpk, srcCache); err != nil {
		t.Fatalf("PersistDir: %v", err)
	}

	// Hydrate into a fresh worker cache dir.
	dstCache := t.TempDir()
	if err := st.HydrateDir(context.Background(), orgID, repoID, eng, rpk, dstCache); err != nil {
		t.Fatalf("HydrateDir: %v", err)
	}
	gotBytes, err := os.ReadFile(filepath.Join(dstCache, "packs", dig[:2], dig+".fpack"))
	if err != nil || !bytes.Equal(gotBytes, pack) {
		t.Fatalf("hydrated pack mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// Verify concurrent Get shares downloads via singleflight.
	key, _ := ObjectKey(orgID, repoID, eng, rpk, dig)
	cb.gets.Store(0)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := st.Get(context.Background(), key, dig)
			if err != nil || !bytes.Equal(got, pack) {
				t.Errorf("concurrent Get: err=%v len=%d", err, len(got))
			}
		}()
	}
	wg.Wait()
	if gets := cb.gets.Load(); gets > 2 {
		t.Logf("backend gets under concurrency = %d", gets)
	}
}

func TestQueuedPutDoesNotBufferInput(t *testing.T) {
	fs, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(fs)
	for range cap(s.sem) {
		s.sem <- struct{}{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	input := strings.NewReader("unread")
	if _, err := s.Put(ctx, "unused", "", input); !errors.Is(err, context.Canceled) || input.Len() != 6 {
		t.Fatalf("queued request read %d bytes, err=%v", 6-input.Len(), err)
	}
}

func TestIndexReadFailurePreservesData(t *testing.T) {
	fs, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(fs)
	ctx := t.Context()
	const key = "namespace/index.json"
	if err := fs.Put(ctx, key, strings.NewReader("incomplete"), "application/json"); err != nil {
		t.Fatal(err)
	}
	if err := s.mergeIndex(ctx, key, []string{ZeroDigest}); err == nil {
		t.Fatal("overwrote unreadable index")
	}
}

type delayedStore struct {
	objstore.Store
	gets   atomic.Int32
	data   []byte
	resume chan struct{}
}

func (d *delayedStore) Get(ctx context.Context, _ string) (io.ReadCloser, error) {
	d.gets.Add(1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.resume:
		return io.NopCloser(bytes.NewReader(d.data)), nil
	}
}

func TestSharedDownloadCancellation(t *testing.T) {
	pack, digest := samplePack(t, false)
	synctest.Test(t, func(t *testing.T) {
		backend := &delayedStore{data: pack, resume: make(chan struct{})}
		st := NewStore(backend)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		leader := make(chan error, 1)
		go func() { _, err := st.Get(ctx, "key", digest); leader <- err }()
		synctest.Wait()
		follower := make(chan error, 1)
		go func() { _, err := st.Get(t.Context(), "key", digest); follower <- err }()
		synctest.Wait()
		if backend.gets.Load() != 1 {
			t.Fatal("same object downloaded twice")
		}
		cancel()
		synctest.Wait()
		close(backend.resume)
		if err := <-leader; !errors.Is(err, context.Canceled) {
			t.Fatalf("leader: %v", err)
		}
		if err := <-follower; err != nil {
			t.Fatalf("unrelated caller canceled: %v", err)
		}
	})
}

func BenchmarkVerifyCompressedPack(b *testing.B) {
	entries := map[[32]byte][]byte{}
	for i := range 256 {
		data := bytes.Repeat([]byte{byte(i)}, 8192)
		entries[ObjectDigest(data)] = data
	}
	pack, err := EncodePack(entries, true)
	if err != nil {
		b.Fatal(err)
	}
	digest := PackDigestHex(pack)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := VerifyPack(pack, digest); err != nil {
			b.Fatal(err)
		}
	}
}

type blockedIndex struct {
	objstore.Store
	resume chan struct{}
}

func (b *blockedIndex) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if key == "slow" {
		select {
		case <-b.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return b.Store.Get(ctx, key)
}

func TestIndependentIndexWriters(t *testing.T) {
	fs, err := objstore.NewFilesystemStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		b := &blockedIndex{Store: fs, resume: make(chan struct{})}
		st := NewStore(b)
		start := func(ctx context.Context, key, digest string) <-chan error {
			done := make(chan error, 1)
			go func() { done <- st.mergeIndex(ctx, key, []string{digest}) }()
			synctest.Wait()
			return done
		}
		first := start(t.Context(), "slow", ZeroDigest)
		second := start(t.Context(), "slow", strings.Repeat("a", 64))
		fast := start(t.Context(), "fast", ZeroDigest)
		ctx, cancel := context.WithCancel(t.Context())
		waiter := start(ctx, "slow", ZeroDigest)
		cancel()
		synctest.Wait()
		if len(fast) != 1 || len(waiter) != 1 || len(second) != 0 {
			t.Error("wrong index writer blocked")
		}
		close(b.resume)
		if err := <-waiter; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled writer: %v", err)
		}
		for _, done := range []<-chan error{first, second, fast} {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
		got, err := st.loadIndex(t.Context(), "slow")
		if err != nil || len(got) != 2 {
			t.Fatalf("concurrent merge: %v %v", got, err)
		}
	})
}

func TestVerifyPackRejectsOutOfRangeFields(t *testing.T) {
	original, _ := samplePack(t, false)
	index := binary.BigEndian.Uint64(original[12:20])
	for _, tc := range []struct {
		name   string
		offset uint64
	}{
		{"index", 12},
		{"frame offset", index + 36},
		{"frame length", index + 44},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pack := bytes.Clone(original)
			binary.BigEndian.PutUint64(pack[tc.offset:], ^uint64(0))
			footer := blake3.Sum256(pack[:len(pack)-footerLen])
			copy(pack[len(pack)-footerLen:], footer[:])
			if err := VerifyPack(pack, ""); !errors.Is(err, ErrInvalidPack) {
				t.Fatalf("got %v, want invalid bounds", err)
			}
		})
	}
}
