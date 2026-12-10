package cli

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestInitPKIAndIssueNodeCert(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	if err := InitPKI(dir); err != nil {
		t.Fatalf("InitPKI failed: %v", err)
	}
	certPath, keyPath, err := IssueNodeCert(dir, "edge1", "198.51.100.20")
	if err != nil {
		t.Fatalf("IssueNodeCert failed: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("missing key file: %v", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	nodePEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA cert")
	}
	nb, _ := pem.Decode(nodePEM)
	nodeCert, err := x509.ParseCertificate(nb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		DNSName:   "198.51.100.20",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("node certificate verification against CA failed: %v", err)
	}
	if _, _, err := IssueNodeCert(dir, "../bad", "198.51.100.20"); err == nil {
		t.Fatal("expected traversal node name to be rejected")
	}
}
