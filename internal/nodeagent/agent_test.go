package nodeagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestPKI(t *testing.T, dir string) (caFile, srvCert, srvKey, cliCert, cliKey string) {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test VPN CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caFile = filepath.Join(dir, "ca.crt")
	writePEM(t, caFile, "CERTIFICATE", caDER)

	makeLeaf := func(cn string, serial int64, isServer bool) (string, string) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		var ips []net.IP
		if isServer {
			eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			ips = []net.IP{net.ParseIP("127.0.0.1")}
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  eku,
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		cPath := filepath.Join(dir, cn+".crt")
		kPath := filepath.Join(dir, cn+".key")
		writePEM(t, cPath, "CERTIFICATE", der)
		writePEM(t, kPath, "EC PRIVATE KEY", keyDER)
		return cPath, kPath
	}

	srvCert, srvKey = makeLeaf("server", 2, true)
	cliCert, cliKey = makeLeaf("client", 3, false)
	return
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		t.Fatal(err)
	}
}

func TestAllowlistsAndValidation(t *testing.T) {
	cfg := ConfigFromEnv()
	cfg.UseSudo = false
	var executed [][]string
	cfg.Runner = func(_ context.Context, argv []string) CmdResult {
		executed = append(executed, argv)
		return CmdResult{ReturnCode: 0, Stdout: "ok-out"}
	}
	ag := New(cfg)

	cases := []struct {
		name     string
		payload  map[string]any
		wantCode int
	}{
		{"evil container", map[string]any{"op": "show_all_dump", "container": "evil;rm -rf /"}, 403},
		{"bad iface", map[string]any{"op": "show_dump", "container": "amnezia-awg2", "iface": "awg0;id"}, 400},
		{"bad wg_cmd", map[string]any{"op": "show_dump", "container": "amnezia-awg2", "wg_cmd": "bash"}, 400},
		{"bad pubkey", map[string]any{"op": "remove_peer", "container": "amnezia-awg2", "iface": "awg0", "pubkey": "not_a_key;id"}, 400},
		{"tc bad ip", map[string]any{"op": "tc_apply", "container": "amnezia-awg2", "iface": "awg0", "ip": "192.168.1.5", "speed": "50"}, 400},
		{"tc bad speed", map[string]any{"op": "tc_apply", "container": "amnezia-awg2", "iface": "awg0", "ip": "10.8.1.5", "speed": "999;id"}, 400},
		{"unknown op", map[string]any{"op": "exec_shell", "container": "amnezia-awg2"}, 400},
	}

	for _, tc := range cases {
		code, resp := ag.HandleVPNOp(tc.payload)
		if code != tc.wantCode || resp["ok"] != false {
			t.Errorf("%s: got (%d, %v), want %d", tc.name, code, resp, tc.wantCode)
		}
	}
	if len(executed) != 0 {
		t.Fatalf("rejected operations must never invoke runner, got %v", executed)
	}

	code, resp := ag.HandleVPNOp(map[string]any{"op": "tc_apply", "container": "amnezia-awg2", "iface": "awg0", "ip": "10.8.1.5", "speed": "50"})
	if code != 200 || resp["ok"] != true {
		t.Fatalf("valid tc_apply failed: %d %v", code, resp)
	}
	if len(executed) != 1 || !strings.Contains(strings.Join(executed[0], " "), "classid 1:105 htb rate 50mbit") {
		t.Fatalf("unexpected tc command: %v", executed)
	}
}

func TestEndToEndMTLSEnforcementAndMetrics(t *testing.T) {
	dir := t.TempDir()
	caFile, srvCert, srvKey, cliCert, cliKey := generateTestPKI(t, dir)

	tlsCfg, err := BuildTLSConfig(caFile, srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenTLS("127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := ConfigFromEnv()
	cfg.AllowedClientIP = "127.0.0.1"
	cfg.UseSudo = false
	cfg.Runner = func(_ context.Context, argv []string) CmdResult {
		return CmdResult{ReturnCode: 0, Stdout: "rtt min/avg/max/mdev = 1.1/2.3/3.5/0.1 ms\n"}
	}
	srv := &http.Server{Handler: New(cfg)}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	baseURL := "https://" + ln.Addr().String()
	caPEM, _ := os.ReadFile(caFile)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
	if _, err := noCertClient.Get(baseURL + "/health"); err == nil {
		t.Fatal("expected mTLS rejection when client presents no certificate")
	}

	pair, err := tls.LoadX509KeyPair(cliCert, cliKey)
	if err != nil {
		t.Fatal(err)
	}
	mtlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      pool,
				Certificates: []tls.Certificate{pair},
			},
		},
	}

	resp, err := mtlsClient.Get(baseURL + "/health")
	if err != nil {
		t.Fatalf("mTLS /health failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	mResp, err := mtlsClient.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("mTLS /metrics failed: %v", err)
	}
	defer mResp.Body.Close()
	var mBody map[string]any
	if err := json.NewDecoder(mResp.Body).Decode(&mBody); err != nil || mBody["ok"] != true {
		t.Fatalf("invalid /metrics JSON: %v, %v", err, mBody)
	}
	metrics := mBody["metrics"].(map[string]any)
	if _, isStr := metrics["cpu"].(string); !isStr {
		t.Errorf("metrics.cpu must be string for Python compatibility, got %T", metrics["cpu"])
	}

	bigPayload := bytes.Repeat([]byte("a"), maxBodyBytes+10)
	r413, err := mtlsClient.Post(baseURL+"/vpn-op", "application/json", bytes.NewReader(bigPayload))
	if err != nil {
		t.Fatal(err)
	}
	defer r413.Body.Close()
	if r413.StatusCode != 413 {
		t.Fatalf("expected 413, got %d", r413.StatusCode)
	}
}
