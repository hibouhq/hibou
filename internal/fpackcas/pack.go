// Package fpackcas verifies, stores and hydrates BLAKE3-addressed .fpack
// summary packs (`FPK1`, Fouine ADR-006) with strict tenant isolation and
// decompression-bomb ceilings (Hibou ADR-066 §5).
package fpackcas

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/blake3"
)

const (
	magic                     = "FPK1"
	flagRaw                   = uint32(0)
	flagZstd                  = uint32(1)
	headerLen                 = 20
	indexEntryLen             = 52
	footerLen                 = 32
	MaxPackBytes              = 32 << 20
	MaxUncompressedFrameBytes = 256 << 20
	MaxEntries                = 65_536
)

var (
	ErrInvalidPack      = errors.New("invalid fpack format")
	ErrPackTooLarge     = errors.New("fpack exceeds size or entry limit")
	ErrDigestMismatch   = errors.New("fpack digest mismatch")
	ErrDecompressFailed = errors.New("fpack zstd decompression failed")
)

// ContentDigest computes Fouine's domain-separated BLAKE3 digest:
// u64_be(len(domain)) || domain || u64_be(len(part)) || part ...
func ContentDigest(domain string, parts ...[]byte) [32]byte {
	h := blake3.New()
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(domain)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(domain))
	for _, p := range parts {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(p)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func PackDigest(pack []byte) [32]byte {
	return ContentDigest("fouine.fpack.v1", pack)
}

func PackDigestHex(pack []byte) string {
	sum := PackDigest(pack)
	return hex.EncodeToString(sum[:])
}

func ObjectDigest(raw []byte) [32]byte {
	return ContentDigest("fouine.cas.object.v1", raw)
}

// VerifyPack validates a raw or zstd-compressed FPK1 packfile against
// MaxPackBytes, footer checksum, canonical index ordering, per-frame
// MaxUncompressedFrameBytes ceiling, and per-entry BLAKE3 object digests.
// If expectedDigestHex is non-empty, it must match PackDigestHex(pack).
func VerifyPack(pack []byte, expectedDigestHex string) error {
	if len(pack) < headerLen+footerLen || len(pack) > MaxPackBytes {
		return fmt.Errorf("%w: length %d", ErrPackTooLarge, len(pack))
	}
	if expectedDigestHex != "" {
		if !isHexDigest(expectedDigestHex) {
			return fmt.Errorf("%w: invalid expected digest", ErrDigestMismatch)
		}
		expectedBytes, _ := hex.DecodeString(expectedDigestHex)
		actual := PackDigest(pack)
		if subtle.ConstantTimeCompare(actual[:], expectedBytes) != 1 {
			return ErrDigestMismatch
		}
	}
	if string(pack[:4]) != magic {
		return fmt.Errorf("%w: bad magic", ErrInvalidPack)
	}
	flags := binary.BigEndian.Uint32(pack[4:8])
	if flags != flagRaw && flags != flagZstd {
		return fmt.Errorf("%w: unsupported flags %d", ErrInvalidPack, flags)
	}
	entryCount := int(binary.BigEndian.Uint32(pack[8:12]))
	if entryCount > MaxEntries {
		return fmt.Errorf("%w: too many entries (%d)", ErrPackTooLarge, entryCount)
	}
	indexOffsetU64 := binary.BigEndian.Uint64(pack[12:20])
	footerStart := len(pack) - footerLen
	indexLen := uint64(entryCount) * uint64(indexEntryLen)
	if indexOffsetU64 < headerLen || indexOffsetU64 > uint64(footerStart) || indexLen > uint64(footerStart)-indexOffsetU64 || indexOffsetU64+indexLen != uint64(footerStart) {
		return fmt.Errorf("%w: invalid index bounds", ErrInvalidPack)
	}
	indexOffset := int(indexOffsetU64)

	expectedFooter := blake3.Sum256(pack[:footerStart])
	if subtle.ConstantTimeCompare(expectedFooter[:], pack[footerStart:]) != 1 {
		return fmt.Errorf("%w: footer checksum mismatch", ErrDigestMismatch)
	}

	var prevDigest []byte
	expectedOffset := headerLen
	var decoded []byte
	var dec *zstd.Decoder
	if flags == flagZstd {
		var err error
		dec, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(MaxUncompressedFrameBytes))
		if err != nil {
			return err
		}
		defer dec.Close()
	}

	for i := 0; i < entryCount; i++ {
		idxStart := indexOffset + i*indexEntryLen
		digest := pack[idxStart : idxStart+32]
		if prevDigest != nil && bytes.Compare(prevDigest, digest) >= 0 {
			return fmt.Errorf("%w: non-canonical index", ErrInvalidPack)
		}
		prevDigest = digest

		frameID := binary.BigEndian.Uint32(pack[idxStart+32 : idxStart+36])
		if frameID != 0 {
			return fmt.Errorf("%w: unsupported frame id %d", ErrInvalidPack, frameID)
		}
		offset := binary.BigEndian.Uint64(pack[idxStart+36 : idxStart+44])
		length := binary.BigEndian.Uint64(pack[idxStart+44 : idxStart+52])
		if offset != uint64(expectedOffset) || length > uint64(indexOffset)-offset {
			return fmt.Errorf("%w: invalid frame offset/length", ErrInvalidPack)
		}
		end := int(offset + length)
		slice := pack[int(offset):end]

		var raw []byte
		if flags == flagRaw {
			raw = slice
		} else {
			// Only the current frame is needed. Reuse its capacity across the pack.
			var err error
			decoded, err = dec.DecodeAll(slice, decoded[:0])
			if errors.Is(err, zstd.ErrDecoderSizeExceeded) || errors.Is(err, zstd.ErrWindowSizeExceeded) || len(decoded) > MaxUncompressedFrameBytes {
				return fmt.Errorf("%w: uncompressed frame exceeds %d bytes", ErrPackTooLarge, MaxUncompressedFrameBytes)
			}
			if err != nil {
				return fmt.Errorf("%w: %v", ErrDecompressFailed, err)
			}
			raw = decoded
		}
		actualObj := ObjectDigest(raw)
		if subtle.ConstantTimeCompare(actualObj[:], digest) != 1 {
			return fmt.Errorf("%w: entry %d object digest mismatch", ErrDigestMismatch, i)
		}
		expectedOffset = end
	}
	if expectedOffset != indexOffset {
		return fmt.Errorf("%w: trailing bytes before index", ErrInvalidPack)
	}
	return nil
}

// EncodePack builds a valid canonical FPK1 packfile (for tests and fixtures).
func EncodePack(entries map[[32]byte][]byte, compress bool) ([]byte, error) {
	if len(entries) > MaxEntries {
		return nil, ErrPackTooLarge
	}
	keys := make([][32]byte, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return bytes.Compare(keys[i][:], keys[j][:]) < 0
	})

	flags := flagRaw
	var enc *zstd.Encoder
	if compress {
		flags = flagZstd
		var err error
		enc, err = zstd.NewWriter(nil)
		if err != nil {
			return nil, err
		}
		defer enc.Close()
	}

	var frames bytes.Buffer
	var index bytes.Buffer
	frameOffset := headerLen
	for _, k := range keys {
		raw := entries[k]
		if ObjectDigest(raw) != k {
			return nil, ErrDigestMismatch
		}
		stored := raw
		if compress {
			stored = enc.EncodeAll(raw, nil)
		}
		if frameOffset+len(stored)+len(keys)*indexEntryLen+footerLen > MaxPackBytes {
			return nil, ErrPackTooLarge
		}
		index.Write(k[:])
		var meta [20]byte
		binary.BigEndian.PutUint32(meta[0:4], 0)
		binary.BigEndian.PutUint64(meta[4:12], uint64(frameOffset))
		binary.BigEndian.PutUint64(meta[12:20], uint64(len(stored)))
		index.Write(meta[:])
		frames.Write(stored)
		frameOffset += len(stored)
	}

	var out bytes.Buffer
	out.WriteString(magic)
	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], flags)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(keys)))
	binary.BigEndian.PutUint64(hdr[8:16], uint64(frameOffset))
	out.Write(hdr[:])
	out.Write(frames.Bytes())
	out.Write(index.Bytes())
	footer := blake3.Sum256(out.Bytes())
	out.Write(footer[:])
	return out.Bytes(), nil
}

func isHexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
