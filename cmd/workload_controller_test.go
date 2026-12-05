package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestGenerateLoopbackCertPEMUsesP384(t *testing.T) {
	pair, caPEM, err := generateLoopbackCertPEM("127.0.0.1", "localhost")
	if err != nil {
		t.Fatalf("generateLoopbackCertPEM: %v", err)
	}
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil {
		t.Fatal("expected valid PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected ECDSA public key, got %T", cert.PublicKey)
	}
	if pub.Curve != elliptic.P384() {
		t.Fatalf("expected ECDSA P-384 curve, got %v", pub.Curve)
	}
	priv, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P384() {
		t.Fatalf("expected ECDSA P-384 private key, got %T", pair.PrivateKey)
	}
}
