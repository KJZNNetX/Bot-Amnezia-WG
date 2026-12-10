package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var pkiNodeNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func writePEM(path, blockType string, der []byte, perm os.FileMode) error {
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	return os.WriteFile(path, data, perm)
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, nil, fmt.Errorf("read ca.crt: %w (run 'vpn-control pki init' first)", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, nil, fmt.Errorf("read ca.key: %w", err)
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, nil, fmt.Errorf("invalid PEM in ca.crt")
	}
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse ca.crt: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, fmt.Errorf("invalid PEM in ca.key")
	}
	caKey, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		pk, err2 := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err2 != nil {
			return nil, nil, fmt.Errorf("parse ca.key: %w", err)
		}
		ec, ok := pk.(*ecdsa.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("ca.key is not an ECDSA key")
		}
		caKey = ec
	}
	return caCert, caKey, nil
}

// InitPKI creates a Root CA and a Controller mTLS client certificate in dir.
func InitPKI(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")

	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	if _, err := os.Stat(caCertPath); err == nil {
		caCert, caKey, err = loadCA(dir)
		if err != nil {
			return err
		}
	} else {
		var err error
		caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		serial, err := randomSerial()
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "KJZNNETx VPN mTLS Root CA", Organization: []string{"KJZNNETx"}},
			NotBefore:             now.Add(-5 * time.Minute),
			NotAfter:              now.AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLenZero:        true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
		if err != nil {
			return err
		}
		keyDER, err := x509.MarshalECPrivateKey(caKey)
		if err != nil {
			return err
		}
		if err := writePEM(caCertPath, "CERTIFICATE", der, 0o644); err != nil {
			return err
		}
		if err := writePEM(caKeyPath, "EC PRIVATE KEY", keyDER, 0o600); err != nil {
			return err
		}
		caCert, err = x509.ParseCertificate(der)
		if err != nil {
			return err
		}
	}

	// Issue controller client cert if absent
	ctrlCertPath := filepath.Join(dir, "controller.crt")
	ctrlKeyPath := filepath.Join(dir, "controller.key")
	if _, err := os.Stat(ctrlCertPath); os.IsNotExist(err) {
		cKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		serial, err := randomSerial()
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: "vpn-controller", Organization: []string{"KJZNNETx"}},
			NotBefore:    now.Add(-5 * time.Minute),
			NotAfter:     now.AddDate(5, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &cKey.PublicKey, caKey)
		if err != nil {
			return err
		}
		keyDER, err := x509.MarshalECPrivateKey(cKey)
		if err != nil {
			return err
		}
		if err := writePEM(ctrlCertPath, "CERTIFICATE", der, 0o644); err != nil {
			return err
		}
		if err := writePEM(ctrlKeyPath, "EC PRIVATE KEY", keyDER, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// IssueNodeCert issues a server mTLS certificate for a managed VPN node with IP SAN.
func IssueNodeCert(dir, nodeName, ipStr string) (certPath, keyPath string, err error) {
	if !pkiNodeNameRe.MatchString(nodeName) {
		return "", "", fmt.Errorf("invalid node name %q (allowed: a-z, 0-9, _, -)", nodeName)
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", "", fmt.Errorf("invalid IP address %q", ipStr)
	}
	if err := InitPKI(dir); err != nil {
		return "", "", err
	}
	caCert, caKey, err := loadCA(dir)
	if err != nil {
		return "", "", err
	}
	nKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "vpn-node-" + nodeName, Organization: []string{"KJZNNETx"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{ip},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &nKey.PublicKey, caKey)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(nKey)
	if err != nil {
		return "", "", err
	}
	certPath = filepath.Join(dir, nodeName+".crt")
	keyPath = filepath.Join(dir, nodeName+".key")
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return "", "", err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", keyDER, 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// RunPKI handles `vpn-control pki init|issue`.
func RunPKI(baseDir string, args []string) int {
	if len(args) == 0 {
		fmt.Println("Использование:")
		fmt.Println("  vpn-control pki init [--dir certs]")
		fmt.Println("  vpn-control pki issue --node <name> --ip <node_ip> [--dir certs]")
		return 1
	}
	defaultDir := filepath.Join(baseDir, "certs")
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("pki init", flag.ExitOnError)
		dir := fs.String("dir", defaultDir, "Certificates directory")
		_ = fs.Parse(args[1:])
		if err := InitPKI(*dir); err != nil {
			fmt.Fprintf(os.Stderr, "❌ Ошибка инициализации PKI: %v\n", err)
			return 1
		}
		fmt.Printf("✓ PKI инициализирована в %s:\n  - ca.crt / ca.key (0600)\n  - controller.crt / controller.key (0600)\n", *dir)
		return 0
	case "issue":
		fs := flag.NewFlagSet("pki issue", flag.ExitOnError)
		dir := fs.String("dir", defaultDir, "Certificates directory")
		node := fs.String("node", "", "Node short name (e.g. edge2)")
		ip := fs.String("ip", "", "Node public/VPN IP for SAN")
		_ = fs.Parse(args[1:])
		if *node == "" || *ip == "" {
			fmt.Fprintln(os.Stderr, "❌ Укажите обязательные флаги: --node <name> --ip <IP>")
			return 1
		}
		certPath, keyPath, err := IssueNodeCert(*dir, *node, *ip)
		if err != nil {
			fmt.Fprintf(os.Stderr, "❌ Ошибка выпуска сертификата: %v\n", err)
			return 1
		}
		fmt.Printf("✓ Сертификат ноды '%s' (%s) выпущен:\n  - %s\n  - %s\n\n", *node, *ip, certPath, keyPath)
		fmt.Println("Скопируйте на удалённую ноду:")
		fmt.Printf("  scp %s %s %s <user>@%s:/opt/vpn-node-agent/certs/\n", filepath.Join(*dir, "ca.crt"), certPath, keyPath, *ip)
		fmt.Println("\nДобавьте в .env контроллера:")
		fmt.Printf("  NODE_AGENT_CA=%s\n", filepath.Join(*dir, "ca.crt"))
		fmt.Printf("  NODE_AGENT_CERT=%s\n", filepath.Join(*dir, "controller.crt"))
		fmt.Printf("  NODE_AGENT_KEY=%s\n", filepath.Join(*dir, "controller.key"))
		fmt.Printf("  NODE_X_AGENT=https://%s:9443\n", *ip)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "Неизвестная подкоманда pki: %s (ожидается init или issue)\n", args[0])
		return 1
	}
}
