package fouinerelease

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This is the Sigstore Public Good trusted_root.json target from
// https://tuf-repo-cdn.sigstore.dev, obtained through Sigstore's authenticated
// TUF root. Refresh it from that TUF target when authorities rotate, and run
// TestVerifySignature to verify that the supported historical release still
// works. Runtime downloads never determine the verification trust root.
//
//go:embed sigstore-trusted-root.json
var trustedRootJSON []byte

const (
	fouineRepository = "https://github.com/hibouhq/fouine"
	githubOIDCIssuer = "https://token.actions.githubusercontent.com"
	runnerEnvHosted  = "github-hosted"
)

var (
	oidFulcioIssuerV1         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidFulcioIssuerV2         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidFulcioRunnerEnv        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	oidFulcioSourceRepoURI    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidFulcioSourceRepoRef    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
	oidCTPrecertificateSCTs   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	defaultParsedTrustedRoot  = sync.OnceValues(func() (*parsedTrustRoot, error) { return parseTrustRoot(trustedRootJSON) })
	allowedBundleMediaTypeSet = map[string]bool{
		"application/vnd.dev.sigstore.bundle.v0.3+json":        true,
		"application/vnd.dev.sigstore.bundle+json;version=0.1": true,
		"application/vnd.dev.sigstore.bundle+json;version=0.2": true,
		"application/vnd.dev.sigstore.bundle+json;version=0.3": true,
	}
)

type timeRange struct {
	start time.Time
	end   time.Time
}

func (tr timeRange) contains(t time.Time) bool {
	if !tr.start.IsZero() && t.Before(tr.start) {
		return false
	}
	if !tr.end.IsZero() && t.After(tr.end) {
		return false
	}
	return true
}

type parsedCA struct {
	roots         *x509.CertPool
	intermediates *x509.CertPool
	validFor      timeRange
}

type parsedLog struct {
	logID    [sha256.Size]byte
	pubKey   crypto.PublicKey
	validFor timeRange
}

type parsedTrustRoot struct {
	cas    []parsedCA
	tlogs  map[[sha256.Size]byte]parsedLog
	ctlogs map[[sha256.Size]byte]parsedLog
}

type rawTimeRange struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

func (r rawTimeRange) parse() (timeRange, error) {
	var tr timeRange
	var err error
	if r.Start != "" {
		if tr.start, err = time.Parse(time.RFC3339Nano, r.Start); err != nil {
			return tr, err
		}
	}
	if r.End != "" {
		if tr.end, err = time.Parse(time.RFC3339Nano, r.End); err != nil {
			return tr, err
		}
	}
	return tr, nil
}

func parseTrustRoot(data []byte) (*parsedTrustRoot, error) {
	var raw struct {
		CertificateAuthorities []struct {
			CertChain struct {
				Certificates []struct {
					RawBytes []byte `json:"rawBytes"`
				} `json:"certificates"`
			} `json:"certChain"`
			ValidFor rawTimeRange `json:"validFor"`
		} `json:"certificateAuthorities"`
		TLogs []struct {
			HashAlgorithm string `json:"hashAlgorithm"`
			LogID         struct {
				KeyID []byte `json:"keyId"`
			} `json:"logId"`
			PublicKey struct {
				RawBytes []byte       `json:"rawBytes"`
				ValidFor rawTimeRange `json:"validFor"`
			} `json:"publicKey"`
		} `json:"tlogs"`
		CTLogs []struct {
			LogID struct {
				KeyID []byte `json:"keyId"`
			} `json:"logId"`
			PublicKey struct {
				RawBytes []byte       `json:"rawBytes"`
				ValidFor rawTimeRange `json:"validFor"`
			} `json:"publicKey"`
		} `json:"ctlogs"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse embedded Sigstore trust root: %w", err)
	}
	out := &parsedTrustRoot{
		tlogs:  make(map[[sha256.Size]byte]parsedLog, len(raw.TLogs)),
		ctlogs: make(map[[sha256.Size]byte]parsedLog, len(raw.CTLogs)),
	}
	for _, ca := range raw.CertificateAuthorities {
		if len(ca.CertChain.Certificates) == 0 {
			continue
		}
		validFor, err := ca.ValidFor.parse()
		if err != nil {
			return nil, fmt.Errorf("parse Fulcio CA validity: %w", err)
		}
		parsed := parsedCA{
			roots:         x509.NewCertPool(),
			intermediates: x509.NewCertPool(),
			validFor:      validFor,
		}
		for _, rawCert := range ca.CertChain.Certificates {
			cert, err := x509.ParseCertificate(rawCert.RawBytes)
			if err != nil {
				return nil, fmt.Errorf("parse Fulcio CA certificate: %w", err)
			}
			if bytes.Equal(cert.RawSubject, cert.RawIssuer) {
				parsed.roots.AddCert(cert)
			} else {
				parsed.intermediates.AddCert(cert)
			}
		}
		out.cas = append(out.cas, parsed)
	}
	for _, tl := range raw.TLogs {
		if tl.HashAlgorithm != "SHA2_256" {
			continue
		}
		entry, err := parseTrustedLog(tl.LogID.KeyID, tl.PublicKey.RawBytes, tl.PublicKey.ValidFor, false)
		if err != nil {
			return nil, fmt.Errorf("parse Rekor log key: %w", err)
		}
		out.tlogs[entry.logID] = entry
	}
	for _, ct := range raw.CTLogs {
		entry, err := parseTrustedLog(ct.LogID.KeyID, ct.PublicKey.RawBytes, ct.PublicKey.ValidFor, true)
		if err != nil {
			return nil, fmt.Errorf("parse CT log key: %w", err)
		}
		out.ctlogs[entry.logID] = entry
	}
	return out, nil
}

func parseTrustedLog(keyID, pubDER []byte, rawValid rawTimeRange, checkKeyDigest bool) (parsedLog, error) {
	if len(keyID) != sha256.Size {
		return parsedLog{}, errors.New("invalid log ID length")
	}
	var id [sha256.Size]byte
	copy(id[:], keyID)
	if checkKeyDigest {
		sum := sha256.Sum256(pubDER)
		if !bytes.Equal(sum[:], keyID) {
			return parsedLog{}, errors.New("log ID does not match public key digest")
		}
	}
	pub, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return parsedLog{}, err
	}
	validFor, err := rawValid.parse()
	if err != nil {
		return parsedLog{}, err
	}
	return parsedLog{logID: id, pubKey: pub, validFor: validFor}, nil
}

type rawBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes []byte `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes []byte `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
		TLogEntries []rawTLogEntry `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	MessageSignature *struct {
		MessageDigest *struct {
			Algorithm string `json:"algorithm"`
			Digest    []byte `json:"digest"`
		} `json:"messageDigest"`
		Signature []byte `json:"signature"`
	} `json:"messageSignature"`
}

type rawTLogEntry struct {
	LogID struct {
		KeyID []byte `json:"keyId"`
	} `json:"logId"`
	IntegratedTime json.RawMessage `json:"integratedTime"`
	InclusionProof *struct {
		LogIndex   json.RawMessage `json:"logIndex"`
		TreeSize   json.RawMessage `json:"treeSize"`
		RootHash   []byte          `json:"rootHash"`
		Hashes     [][]byte        `json:"hashes"`
		Checkpoint struct {
			Envelope string `json:"envelope"`
		} `json:"checkpoint"`
	} `json:"inclusionProof"`
	CanonicalizedBody []byte `json:"canonicalizedBody"`
}

func verifySignature(version string, manifest, bundleJSON []byte) error {
	tr, err := defaultParsedTrustedRoot()
	if err != nil {
		return err
	}
	return verifySignatureWithRoot(tr, version, manifest, bundleJSON)
}

func verifySignatureWithRoot(tr *parsedTrustRoot, version string, manifest, bundleJSON []byte) error {
	var b rawBundle
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		return fmt.Errorf("parse fouine Sigstore bundle: %w", err)
	}
	if !allowedBundleMediaTypeSet[b.MediaType] {
		return fmt.Errorf("unsupported fouine Sigstore bundle mediaType %q", b.MediaType)
	}
	if b.MessageSignature == nil || len(b.MessageSignature.Signature) == 0 {
		return errors.New("fouine checksum bundle does not contain a message signature")
	}
	manifestSum := sha256.Sum256(manifest)
	if md := b.MessageSignature.MessageDigest; md != nil {
		if md.Algorithm != "SHA2_256" || !bytes.Equal(md.Digest, manifestSum[:]) {
			return errors.New("fouine bundle message digest does not match SHA256SUMS")
		}
	}

	leafDER, err := extractLeafCertDER(&b)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return fmt.Errorf("parse signing certificate: %w", err)
	}
	ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("unsupported signing certificate key type")
	}
	if !ecdsa.VerifyASN1(ecPub, manifestSum[:], b.MessageSignature.Signature) {
		return fmt.Errorf("invalid signature over SHA256SUMS for v%s", version)
	}

	if len(b.VerificationMaterial.TLogEntries) == 0 {
		return errors.New("fouine Sigstore bundle is missing transparency log entries")
	}
	var verifiedEntry bool
	var obsTime time.Time
	var lastErr error
	for _, entry := range b.VerificationMaterial.TLogEntries {
		t, err := verifyTLogEntry(tr, &entry, manifestSum, b.MessageSignature.Signature, leaf)
		if err != nil {
			lastErr = err
			continue
		}
		obsTime = t
		verifiedEntry = true
		break
	}
	if !verifiedEntry {
		return fmt.Errorf("verify Rekor transparency log entry: %w", lastErr)
	}

	issuerCert, err := verifyFulcioChain(tr, leaf, obsTime)
	if err != nil {
		return fmt.Errorf("verify Fulcio certificate chain: %w", err)
	}
	if err := verifyGitHubIdentity(leaf, version); err != nil {
		return fmt.Errorf("verify fouine release identity for v%s: %w", version, err)
	}
	if err := verifyCertificateSCTs(tr, leaf, issuerCert); err != nil {
		return fmt.Errorf("verify certificate transparency SCT: %w", err)
	}
	return nil
}

func extractLeafCertDER(b *rawBundle) ([]byte, error) {
	if c := b.VerificationMaterial.Certificate; c != nil && len(c.RawBytes) > 0 {
		return c.RawBytes, nil
	}
	if chain := b.VerificationMaterial.X509CertificateChain; chain != nil && len(chain.Certificates) > 0 {
		return chain.Certificates[0].RawBytes, nil
	}
	return nil, errors.New("fouine Sigstore bundle is missing signing certificate")
}

func parseFlexibleInt64(raw json.RawMessage) (int64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, errors.New("missing integer field")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return strconv.ParseInt(s, 10, 64)
}

func verifyTLogEntry(tr *parsedTrustRoot, entry *rawTLogEntry, manifestSum [sha256.Size]byte, sig []byte, leaf *x509.Certificate) (time.Time, error) {
	if len(entry.LogID.KeyID) != sha256.Size {
		return time.Time{}, errors.New("invalid Rekor log ID length")
	}
	var logID [sha256.Size]byte
	copy(logID[:], entry.LogID.KeyID)
	tlog, ok := tr.tlogs[logID]
	if !ok {
		return time.Time{}, errors.New("untrusted Rekor log ID")
	}
	sec, err := parseFlexibleInt64(entry.IntegratedTime)
	if err != nil || sec <= 0 {
		return time.Time{}, errors.New("invalid Rekor integratedTime")
	}
	obsTime := time.Unix(sec, 0).UTC()
	if !tlog.validFor.contains(obsTime) {
		return time.Time{}, errors.New("rekor integratedTime outside log key validity")
	}
	if obsTime.Before(leaf.NotBefore) || obsTime.After(leaf.NotAfter) {
		return time.Time{}, errors.New("rekor integratedTime outside signing certificate validity")
	}
	if len(entry.CanonicalizedBody) == 0 {
		return time.Time{}, errors.New("missing Rekor canonicalizedBody")
	}
	if err := verifyHashedRekordBody(entry.CanonicalizedBody, manifestSum, sig, leaf.Raw); err != nil {
		return time.Time{}, err
	}
	ip := entry.InclusionProof
	if ip == nil {
		return time.Time{}, errors.New("missing Rekor Merkle inclusion proof")
	}
	idx, err := parseFlexibleInt64(ip.LogIndex)
	if err != nil || idx < 0 {
		return time.Time{}, errors.New("invalid inclusion proof logIndex")
	}
	size, err := parseFlexibleInt64(ip.TreeSize)
	if err != nil || size <= 0 {
		return time.Time{}, errors.New("invalid inclusion proof treeSize")
	}
	leafHash := hashLeaf(entry.CanonicalizedBody)
	if err := verifyInclusionProof(leafHash, uint64(idx), uint64(size), ip.Hashes, ip.RootHash); err != nil {
		return time.Time{}, err
	}
	if err := verifyCheckpoint(ip.Checkpoint.Envelope, tlog, uint64(size), ip.RootHash); err != nil {
		return time.Time{}, err
	}
	return obsTime, nil
}

func verifyHashedRekordBody(bodyJSON []byte, manifestSum [sha256.Size]byte, sig, leafRaw []byte) error {
	var body struct {
		Kind string `json:"kind"`
		Spec struct {
			Data struct {
				Hash struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"hash"`
			} `json:"data"`
			Signature struct {
				Content   []byte `json:"content"`
				PublicKey struct {
					Content []byte `json:"content"`
				} `json:"publicKey"`
			} `json:"signature"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(bodyJSON, &body); err != nil {
		return fmt.Errorf("parse Rekor entry body: %w", err)
	}
	if body.Kind != "hashedrekord" {
		return fmt.Errorf("unsupported Rekor entry kind %q", body.Kind)
	}
	if !strings.EqualFold(body.Spec.Data.Hash.Algorithm, "sha256") {
		return errors.New("unsupported Rekor hash algorithm")
	}
	hashBytes, err := hex.DecodeString(body.Spec.Data.Hash.Value)
	if err != nil || !bytes.Equal(hashBytes, manifestSum[:]) {
		return errors.New("rekor entry digest does not match SHA256SUMS")
	}
	if !bytes.Equal(body.Spec.Signature.Content, sig) {
		return errors.New("rekor entry signature does not match bundle signature")
	}
	block, _ := pem.Decode(body.Spec.Signature.PublicKey.Content)
	if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, leafRaw) {
		return errors.New("rekor entry certificate does not match bundle certificate")
	}
	return nil
}

func hashLeaf(data []byte) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte{0x00})
	_, _ = h.Write(data)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hashNode(left, right []byte) [sha256.Size]byte {
	h := sha256.New()
	_, _ = h.Write([]byte{0x01})
	_, _ = h.Write(left)
	_, _ = h.Write(right)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func verifyInclusionProof(leafHash [sha256.Size]byte, logIndex, treeSize uint64, hashes [][]byte, rootHash []byte) error {
	if treeSize == 0 || logIndex >= treeSize {
		return errors.New("invalid Merkle inclusion proof bounds")
	}
	if len(rootHash) != sha256.Size {
		return errors.New("invalid Merkle root hash length")
	}
	if treeSize == 1 {
		if len(hashes) != 0 || !bytes.Equal(leafHash[:], rootHash) {
			return errors.New("invalid single-leaf Merkle proof")
		}
		return nil
	}
	fn := logIndex
	sn := treeSize - 1
	r := leafHash
	for _, h := range hashes {
		if sn == 0 {
			return errors.New("extra hashes in Merkle inclusion proof")
		}
		if len(h) != sha256.Size {
			return errors.New("invalid Merkle proof node hash length")
		}
		if fn&1 == 1 || fn == sn {
			r = hashNode(h, r[:])
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = hashNode(r[:], h)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !bytes.Equal(r[:], rootHash) {
		return errors.New("merkle inclusion proof verification failed")
	}
	return nil
}

func verifyCheckpoint(envelope string, tlog parsedLog, treeSize uint64, rootHash []byte) error {
	noteBody, sigSection, ok := strings.Cut(envelope, "\n\n")
	if !ok {
		return errors.New("malformed Rekor checkpoint envelope")
	}
	lines := strings.Split(noteBody, "\n")
	if len(lines) < 3 {
		return errors.New("malformed Rekor checkpoint body")
	}
	cpSize, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || cpSize != treeSize {
		return errors.New("checkpoint tree size does not match inclusion proof")
	}
	cpRoot, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || !bytes.Equal(cpRoot, rootHash) {
		return errors.New("checkpoint root hash does not match inclusion proof")
	}
	signedMsg := []byte(noteBody + "\n")
	signedDigest := sha256.Sum256(signedMsg)
	for _, line := range strings.Split(strings.TrimSpace(sigSection), "\n") {
		rest, ok := strings.CutPrefix(line, "\u2014 ")
		if !ok {
			continue
		}
		_, b64Sig, ok := strings.Cut(rest, " ")
		if !ok {
			continue
		}
		rawSig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Sig))
		if err != nil || len(rawSig) < 5 {
			continue
		}
		if !bytes.Equal(rawSig[:4], tlog.logID[:4]) {
			continue
		}
		sigBytes := rawSig[4:]
		switch pk := tlog.pubKey.(type) {
		case *ecdsa.PublicKey:
			if ecdsa.VerifyASN1(pk, signedDigest[:], sigBytes) {
				return nil
			}
		case ed25519.PublicKey:
			if ed25519.Verify(pk, signedMsg, sigBytes) {
				return nil
			}
		}
	}
	return errors.New("checkpoint signature verification failed")
}

func verifyFulcioChain(tr *parsedTrustRoot, leaf *x509.Certificate, at time.Time) (*x509.Certificate, error) {
	var lastErr error
	for _, ca := range tr.cas {
		if !ca.validFor.contains(at) {
			continue
		}
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:         ca.roots,
			Intermediates: ca.intermediates,
			CurrentTime:   at,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		})
		if err != nil {
			lastErr = err
			continue
		}
		if len(chains) > 0 && len(chains[0]) >= 2 {
			return chains[0][1], nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no trusted Fulcio CA valid at signing time")
	}
	return nil, lastErr
}

func decodeFulcioExtString(value []byte, allowRaw bool) (string, bool) {
	if len(value) == 0 {
		return "", false
	}
	if value[0] == 0x0c {
		var s string
		rest, err := asn1.Unmarshal(value, &s)
		if err == nil && len(rest) == 0 {
			return s, true
		}
		return "", false
	}
	if allowRaw {
		return string(value), true
	}
	return "", false
}

func verifyGitHubIdentity(leaf *x509.Certificate, version string) error {
	ref := "refs/tags/v" + version
	expectedSAN := fouineRepository + "/.github/workflows/release.yml@" + ref
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != expectedSAN {
		return fmt.Errorf("unexpected certificate SAN %v", leaf.URIs)
	}
	var issuer, issuerV1, runnerEnv, repoURI, repoRef string
	for _, ext := range leaf.Extensions {
		switch {
		case ext.Id.Equal(oidFulcioIssuerV2):
			if s, ok := decodeFulcioExtString(ext.Value, false); ok {
				issuer = s
			}
		case ext.Id.Equal(oidFulcioIssuerV1):
			if s, ok := decodeFulcioExtString(ext.Value, true); ok {
				issuerV1 = s
			}
		case ext.Id.Equal(oidFulcioRunnerEnv):
			if s, ok := decodeFulcioExtString(ext.Value, false); ok {
				runnerEnv = s
			}
		case ext.Id.Equal(oidFulcioSourceRepoURI):
			if s, ok := decodeFulcioExtString(ext.Value, false); ok {
				repoURI = s
			}
		case ext.Id.Equal(oidFulcioSourceRepoRef):
			if s, ok := decodeFulcioExtString(ext.Value, false); ok {
				repoRef = s
			}
		}
	}
	if issuer == "" {
		issuer = issuerV1
	}
	if issuer != githubOIDCIssuer {
		return fmt.Errorf("unexpected OIDC issuer %q", issuer)
	}
	if runnerEnv != runnerEnvHosted {
		return fmt.Errorf("unexpected runner environment %q", runnerEnv)
	}
	if repoURI != fouineRepository {
		return fmt.Errorf("unexpected source repository URI %q", repoURI)
	}
	if repoRef != ref {
		return fmt.Errorf("unexpected source repository ref %q", repoRef)
	}
	return nil
}

func verifyCertificateSCTs(tr *parsedTrustRoot, leaf, issuer *x509.Certificate) error {
	var rawSCTExt []byte
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidCTPrecertificateSCTs) {
			rawSCTExt = ext.Value
			break
		}
	}
	if len(rawSCTExt) == 0 {
		return errors.New("signing certificate is missing embedded CT SCT extension")
	}
	var sctListOctets []byte
	if rest, err := asn1.Unmarshal(rawSCTExt, &sctListOctets); err != nil || len(rest) != 0 {
		return errors.New("malformed CT SCT extension ASN.1")
	}
	precertTBS, err := reconstructPrecertTBS(leaf.RawTBSCertificate)
	if err != nil {
		return fmt.Errorf("reconstruct precertificate TBSCertificate: %w", err)
	}
	issuerKeyHash := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)

	if len(sctListOctets) < 2 {
		return errors.New("truncated SCT list")
	}
	listLen := int(binary.BigEndian.Uint16(sctListOctets[:2]))
	pos := 2
	if pos+listLen != len(sctListOctets) {
		return errors.New("invalid SCT list length")
	}
	for pos < len(sctListOctets) {
		if pos+2 > len(sctListOctets) {
			return errors.New("truncated SCT length")
		}
		sctLen := int(binary.BigEndian.Uint16(sctListOctets[pos : pos+2]))
		pos += 2
		if pos+sctLen > len(sctListOctets) {
			return errors.New("truncated SCT entry")
		}
		if verifySingleSCT(tr, sctListOctets[pos:pos+sctLen], issuerKeyHash, precertTBS) {
			return nil
		}
		pos += sctLen
	}
	return errors.New("no valid SCT from a trusted CT log")
}

func verifySingleSCT(tr *parsedTrustRoot, sct []byte, issuerKeyHash [sha256.Size]byte, precertTBS []byte) bool {
	// RFC 6962 §3.2: version(1) + logID(32) + timestamp(8) + extLen(2) + ext + hashAlg(1) + sigAlg(1) + sigLen(2) + sig
	if len(sct) < 47 || sct[0] != 0 {
		return false
	}
	var logID [sha256.Size]byte
	copy(logID[:], sct[1:33])
	ctlog, ok := tr.ctlogs[logID]
	if !ok {
		return false
	}
	tsMs := binary.BigEndian.Uint64(sct[33:41])
	sctTime := time.UnixMilli(int64(tsMs)).UTC() // #nosec G115 -- bounded epoch timestamp check below
	if tsMs > uint64(1<<62) || !ctlog.validFor.contains(sctTime) {
		return false
	}
	extLen := int(binary.BigEndian.Uint16(sct[41:43]))
	idx := 43 + extLen
	if idx+4 > len(sct) {
		return false
	}
	sctExt := sct[43:idx]
	hashAlg := sct[idx]
	sigAlg := sct[idx+1]
	sigLen := int(binary.BigEndian.Uint16(sct[idx+2 : idx+4]))
	idx += 4
	if hashAlg != 4 || idx+sigLen != len(sct) {
		return false
	}
	sig := sct[idx : idx+sigLen]

	h := sha256.New()
	_, _ = h.Write([]byte{0x00, 0x00}) // sct_version=v1, signature_type=certificate_timestamp
	_, _ = h.Write(sct[33:41])         // timestamp
	_, _ = h.Write([]byte{0x00, 0x01}) // entry_type=precert_entry
	_, _ = h.Write(issuerKeyHash[:])
	tbsLen := len(precertTBS)
	if tbsLen > 0xffffff {
		return false
	}
	var tbsLenBuf [4]byte
	binary.BigEndian.PutUint32(tbsLenBuf[:], uint32(tbsLen)) // #nosec G115 -- checked <= 0xffffff above
	_, _ = h.Write(tbsLenBuf[1:])
	_, _ = h.Write(precertTBS)
	var extLenBuf [2]byte
	binary.BigEndian.PutUint16(extLenBuf[:], uint16(extLen)) // #nosec G115 -- read from uint16 above
	_, _ = h.Write(extLenBuf[:])
	_, _ = h.Write(sctExt)
	digest := h.Sum(nil)

	switch pk := ctlog.pubKey.(type) {
	case *ecdsa.PublicKey:
		return sigAlg == 3 && ecdsa.VerifyASN1(pk, digest, sig)
	case *rsa.PublicKey:
		return sigAlg == 1 && rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest, sig) == nil
	default:
		return false
	}
}

func reconstructPrecertTBS(rawTBS []byte) ([]byte, error) {
	var tbsSeq asn1.RawValue
	if rest, err := asn1.Unmarshal(rawTBS, &tbsSeq); err != nil || len(rest) != 0 {
		return nil, errors.New("invalid TBSCertificate ASN.1")
	}
	var fields []asn1.RawValue
	for rem := tbsSeq.Bytes; len(rem) > 0; {
		var f asn1.RawValue
		var err error
		if rem, err = asn1.Unmarshal(rem, &f); err != nil {
			return nil, err
		}
		fields = append(fields, f)
	}
	var rebuilt bytes.Buffer
	foundSCT := false
	for _, f := range fields {
		if f.Class == asn1.ClassContextSpecific && f.Tag == 3 && f.IsCompound {
			var extsSeq asn1.RawValue
			if rest, err := asn1.Unmarshal(f.Bytes, &extsSeq); err != nil || len(rest) != 0 {
				return nil, errors.New("invalid extensions sequence")
			}
			var filtered bytes.Buffer
			for rem := extsSeq.Bytes; len(rem) > 0; {
				var extRaw asn1.RawValue
				var err error
				if rem, err = asn1.Unmarshal(rem, &extRaw); err != nil {
					return nil, err
				}
				var oid asn1.ObjectIdentifier
				if _, err := asn1.Unmarshal(extRaw.Bytes, &oid); err != nil {
					return nil, err
				}
				if oid.Equal(oidCTPrecertificateSCTs) {
					foundSCT = true
					continue
				}
				filtered.Write(extRaw.FullBytes)
			}
			newExtsSeq, err := asn1.Marshal(asn1.RawValue{
				Class:      asn1.ClassUniversal,
				Tag:        asn1.TagSequence,
				IsCompound: true,
				Bytes:      filtered.Bytes(),
			})
			if err != nil {
				return nil, err
			}
			wrapped, err := asn1.Marshal(asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        3,
				IsCompound: true,
				Bytes:      newExtsSeq,
			})
			if err != nil {
				return nil, err
			}
			rebuilt.Write(wrapped)
			continue
		}
		rebuilt.Write(f.FullBytes)
	}
	if !foundSCT {
		return nil, errors.New("SCT extension not found in TBSCertificate")
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      rebuilt.Bytes(),
	})
}
