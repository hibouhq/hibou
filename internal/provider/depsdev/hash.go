package depsdev

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ArtifactHash accepts only a complete registry checksum. Never forward a
// lockfile token directly, including SRI options or additional values.
func ArtifactHash(system, integrity string) (algorithm, value string, ok bool) {
	allow256 := system == SystemCargo || system == SystemPyPI || system == SystemRubyGems || system == SystemMaven || system == SystemNuGet
	allow512 := system == SystemNPM || system == SystemNuGet || system == SystemMaven
	if allow256 && len(integrity) == 64 {
		digest, err := hex.DecodeString(integrity)
		if err == nil {
			return "SHA256", base64.StdEncoding.EncodeToString(digest), true
		}
	}
	if encoded, found := strings.CutPrefix(integrity, "sha512-"); allow512 && found && len(encoded) == 88 {
		digest, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err == nil && len(digest) == 64 {
			return "SHA512", base64.StdEncoding.EncodeToString(digest), true
		}
	}
	return "", "", false
}

type HashResult struct {
	Matched    bool
	Licenses   []string
	RetryAfter time.Duration
	Throttled  bool
}

var errHashLookup = errors.New("deps.dev hash lookup unavailable")

// QueryHash sends only the digest. The expected coordinates stay local even
// when the provider returns no match or an upstream redirects the request.
func (c *Client) QueryHash(ctx context.Context, want VersionKey, integrity string) (HashResult, error) {
	algorithm, value, ok := ArtifactHash(want.System, integrity)
	if !ok {
		return HashResult{}, errors.New("invalid registry checksum")
	}
	params := url.Values{"hash.type": {algorithm}, "hash.value": {value}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v3/query?"+params.Encode(), nil)
	if err != nil {
		return HashResult{}, errHashLookup
	}
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return HashResult{}, errHashLookup
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return HashResult{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		wait := time.Minute
		raw := resp.Header.Get("Retry-After")
		if seconds, err := strconv.ParseUint(raw, 10, 32); err == nil {
			wait = max(wait, time.Duration(seconds)*time.Second)
		} else if date, err := http.ParseTime(raw); err == nil {
			wait = max(wait, time.Until(date))
		}
		return HashResult{RetryAfter: wait, Throttled: resp.StatusCode == http.StatusTooManyRequests || raw != ""}, errHashLookup
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var response struct {
		Results []struct {
			Version struct {
				VersionKey VersionKey `json:"versionKey"`
				VersionInfo
			} `json:"version"`
		} `json:"results"`
	}
	if err != nil || len(body) > limit || json.Unmarshal(body, &response) != nil || response.Results == nil {
		return HashResult{}, errHashLookup
	}
	var result HashResult
	for _, row := range response.Results {
		if row.Version.VersionKey != want {
			continue
		}
		if result.Matched {
			return HashResult{}, errHashLookup
		}
		result = HashResult{Matched: true, Licenses: row.Version.DeclaredLicenses()}
	}
	return result, nil
}
