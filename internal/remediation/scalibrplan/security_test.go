package scalibrplan

import (
	"context"
	"net/url"
	"testing"

	"github.com/hibouhq/hibou/internal/remediation"
)

func TestSafeRegistryTransportURLRules(t *testing.T) {
	rt := safeRegistryTransport{
		allowHTTP:    true,
		allowedHosts: []string{"repo.maven.apache.org", "127.0.0.1", "localhost"},
	}

	mustAllow := []string{
		"https://REPO.MAVEN.APACHE.ORG/maven2/com/example/a/1.0/a-1.0.pom",
		"http://127.0.0.1:8080/maven2/com/example/a/1.0/a-1.0.pom",
		"http://LOCALHOST:8080/simple/pkg/",
	}
	for _, raw := range mustAllow {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !rt.isAllowedURL(u) {
			t.Errorf("expected URL %q to be allowed", raw)
		}
	}

	mustDeny := []string{
		"http://repo.maven.apache.org/maven2/com/example/a/1.0/a-1.0.pom",
		"https://user:pass@repo.maven.apache.org/maven2/com/example/a/1.0/a-1.0.pom",
		"https://evil.example/maven2/com/example/a/1.0/a-1.0.pom",
	}
	for _, raw := range mustDeny {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if rt.isAllowedURL(u) {
			t.Errorf("expected URL %q to be denied", raw)
		}
	}
}

func TestMavenURLNamespaceGuardBlocksPrivateParentPOM(t *testing.T) {
	privTrue := true
	privFalse := false
	guard := newMavenURLNamespaceGuard("https://repo.maven.apache.org/maven2", func(_ context.Context, purls []string) ([]remediation.AdvisoryMatch, error) {
		out := make([]remediation.AdvisoryMatch, 0, len(purls))
		for _, p := range purls {
			isPriv := p == "pkg:maven/com.corp.internal/parent-bom@0.0.0"
			flag := &privFalse
			if isPriv {
				flag = &privTrue
			}
			out = append(out, remediation.AdvisoryMatch{Purl: p, Supported: true, PrivateNamespace: flag})
		}
		return out, nil
	})

	pubURL, _ := url.Parse("https://repo.maven.apache.org/maven2/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.pom")
	if err := guard(t.Context(), pubURL); err != nil {
		t.Fatalf("expected public Maven parent POM to pass, got %v", err)
	}

	privURL, _ := url.Parse("https://repo.maven.apache.org/maven2/com/corp/internal/parent-bom/1.0.0/parent-bom-1.0.0.pom")
	if err := guard(t.Context(), privURL); err == nil {
		t.Fatal("expected private Maven parent POM fetch to be blocked")
	}
}
