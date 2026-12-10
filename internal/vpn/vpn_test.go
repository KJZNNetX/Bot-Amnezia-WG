package vpn

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
)

func TestValidatorsFormattingAndQoSClassID(t *testing.T) {
	if !ValidateVPNIP("10.8.0.15", "10.8.0.0/16") {
		t.Fatal("expected 10.8.0.15 valid in 10.8.0.0/16")
	}
	if ValidateVPNIP("192.168.1.1", "10.8.0.0/16") {
		t.Fatal("expected 192.168.1.1 rejected outside subnet")
	}
	if ValidateVPNIP("10.8.0.1; id", "10.8.0.0/16") {
		t.Fatal("expected shell injection rejected")
	}

	gotAlias := SanitizeAlias("  Привет Мир! 🚀 123456789012345678901234567890  ")
	if len([]rune(gotAlias)) > 30 {
		t.Fatalf("SanitizeAlias exceeded 30 runes: %q (%d)", gotAlias, len([]rune(gotAlias)))
	}

	if got := FormatBytes(1024 * 1024); !strings.Contains(got, "1.0") {
		t.Fatalf("FormatBytes(1MiB) = %q", got)
	}
	if id, err := GetClassID("10.8.0.42"); err != nil || id == "" {
		t.Fatalf("GetClassID(10.8.0.42) = %q, %v", id, err)
	}
	if _, err := GetClassID("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP in GetClassID")
	}
	if q := ShellQuote("foo'bar"); q != `'foo'\''bar'` {
		t.Fatalf("ShellQuote unexpected: %s", q)
	}
}

func TestResolveTargetNodeAndConfToAmneziaLink(t *testing.T) {
	nodes := []config.NodeSpec{
		{ID: "node_1", Name: "amnezia-awg2", Alias: "⚡ Entry Node", Host: "local"},
		{ID: "node_2", Name: "amnezia-awg", Alias: "🛡️ Exit Node", Host: "198.51.100.20"},
	}
	if n := ResolveTargetNode(nodes, "🛡️ Exit Node"); n == nil || n.ID != "node_2" {
		t.Fatalf("ResolveTargetNode failed: %+v", n)
	}
	if n := ResolveTargetNode(nodes, "unknown"); n != nil {
		t.Fatalf("expected nil on unknown alias with multiple nodes, got %+v", n)
	}

	sampleConf := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.0.5/32
DNS = 1.1.1.1
Jc = 4
Jmin = 40
Jmax = 70
S1 = 10
S2 = 20
H1 = 100
H2 = 200
H3 = 300
H4 = 400

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.20:51820
PersistentKeepalive = 25
`
	link := ConfToAmneziaVPNLink(sampleConf, "TestNode", "MyDevice", "awg0")
	if !strings.HasPrefix(link, "vpn://") {
		t.Fatalf("expected vpn:// prefix, got %q", link)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "vpn://"))
	if err != nil || len(raw) < 6 {
		t.Fatalf("base64 decode failed: %v", err)
	}
	uncompLen := binary.BigEndian.Uint32(raw[:4])
	zr, err := zlib.NewReader(bytes.NewReader(raw[4:]))
	if err != nil {
		t.Fatalf("zlib reader failed: %v", err)
	}
	defer zr.Close()
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("zlib read failed: %v", err)
	}
	if uint32(len(plain)) != uncompLen {
		t.Fatalf("qCompress length header %d != %d", uncompLen, len(plain))
	}
	var obj map[string]any
	if err := json.Unmarshal(plain, &obj); err != nil {
		t.Fatalf("invalid JSON in vpn:// payload: %v", err)
	}
	if obj["hostName"] != "198.51.100.20" {
		t.Fatalf("unexpected hostName in payload: %v", obj["hostName"])
	}
}
