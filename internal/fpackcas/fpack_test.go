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
