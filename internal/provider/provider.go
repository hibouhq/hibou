package provider

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/hibouhq/hibou/internal/advisory"
)

// ErrInitializing reports that a local advisory mirror has not yet completed
// its one-time initial import. Cache and reuse still fail closed, while scans
// with other healthy providers can complete during the bootstrap window.
var ErrInitializing = errors.New("provider is initializing")

type PackageQuery struct {
	Ecosystem string
	Name      string
	Version   string
	// Distro is the purl "distro" qualifier for OS packages ("alpine-3.18.4",
	// "debian-12"). Empty for language ecosystems. Providers that match distro
	// advisories need it to stay release-accurate.
	Distro string
	// SourceRepo is the package's source repository ("https://github.com/
	// nodejs/undici"), as deps.dev reports it. Empty when unknown. It lets a
	// provider find advisories filed against the repository rather than the
	// package (OSV's git-range records). It is not part of the cache key.
	SourceRepo string
}

type AdvisoryResult struct {
	ProviderName   string
	ProviderID     string
	Aliases        []string
	Title          string
	Description    string
	Ratings        []advisory.Rating
	CWEIDs         []string
	IsMalware      bool
	MalwareType    *string
	AffectedRanges []advisory.AffectedRange
	PublishedAt    *time.Time
	WithdrawnAt    *time.Time
	RawData        json.RawMessage
}

func (r AdvisoryResult) ToIngestResult() advisory.IngestResult {
	return advisory.IngestResult{
		ProviderID:     r.ProviderID,
		Aliases:        append([]string(nil), r.Aliases...),
		Title:          r.Title,
		Description:    r.Description,
		Ratings:        append([]advisory.Rating(nil), r.Ratings...),
		CWEIDs:         append([]string(nil), r.CWEIDs...),
		IsMalware:      r.IsMalware,
		MalwareType:    r.MalwareType,
		AffectedRanges: append([]advisory.AffectedRange(nil), r.AffectedRanges...),
		PublishedAt:    r.PublishedAt,
		WithdrawnAt:    r.WithdrawnAt,
		RawData:        r.RawData,
	}
}

type AdvisoryProvider interface {
	Name() string
	SupportedEcosystems() []string
	QueryPackages(ctx context.Context, queries []PackageQuery) ([]AdvisoryResult, error)
	BatchSize() int
}

// AvailabilityChecker prevents cached or reused results from hiding an
// unavailable local advisory mirror.
type AvailabilityChecker interface {
	CheckAvailability(context.Context) error
}
