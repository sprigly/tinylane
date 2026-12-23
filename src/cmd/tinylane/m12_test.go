package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSubUserinfo(t *testing.T) {
	si := parseSubUserinfo("upload=1073741824; download=2147483648; total=10737418240; expire=1799999999")
	if !si.Has || si.Up != 1073741824 || si.Down != 2147483648 || si.Total != 10737418240 || si.Expire != 1799999999 {
		t.Fatalf("unexpected subInfo: %+v", si)
	}
	if empty := parseSubUserinfo(""); empty.Has {
		t.Fatalf("empty header should not set Has")
	}
	sci := parseSubUserinfo("UPLOAD=1e6; total=5e9")
	if !sci.Has || sci.Up != 1000000 || sci.Total != 5000000000 {
		t.Fatalf("scientific notation parse failed: %+v", sci)
	}
}

func TestBlockQUICAndAdBlockDNSGen(t *testing.T) {
	dir := t.TempDir()
	c := &Config{
		Enabled:     true,
		Mode:        "rule",
		MainGroup:   "proxy",
		GlobalGroup: "proxy",
		LogLevel:    "warn",
		TProxyPort:  7893,
		DNSPort:     1053,
		FwMark:      0x7a,
		RouteTable:  100,
		BlockQUIC:   true,
		Nodes: []Node{
			{Name: "hk1", Outbound: M{"type": "vless", "server": "1.2.3.4", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000000"}},
		},
		Groups: []Group{{Name: "proxy", Type: "select", Members: []string{"hk1"}}},
	}
	c.LAN.Iface = "br-lan"
	c.LAN.CIDR = []string{"192.168.1.0/24"}
	c.ClashAPI.Listen = "127.0.0.1:9090"
	c.ClashAPI.Secret = "secret"
	c.DNS.CN = []string{"223.5.5.5"}
	c.DNS.Foreign = []string{"https://1.1.1.1/dns-query"}
	c.DNS.Detour = "proxy"
	c.RuleSets.Dir = dir
	c.DirectTimeoutS = 15
	c.CustomRuleSets = []CustomRuleSet{
		{Name: "ads", URL: "https://example.com/ads.json", Format: "source", Outbound: "block", Update: "weekly", HasDomain: true},
	}
	c.computeEff()
	rsPath := customRSPath(c, c.CustomRuleSets[0])
	os.MkdirAll(filepath.Dir(rsPath), 0o755)
	os.WriteFile(rsPath, []byte(`{"version":3,"rules":[{"domain_suffix":["ads.example.com"]}]}`), 0o644)

	data, err := genSB(c)
	if err != nil {
		t.Fatalf("genSB failed: %v", err)
	}
	s := string(data)
	if !strings.Contains(s, `"protocol": "quic"`) || !strings.Contains(s, `"action": "reject"`) {
		t.Fatalf("missing BlockQUIC rule in generated sing-box config")
	}
	if !strings.Contains(s, `"rcode": "NXDOMAIN"`) {
		t.Fatalf("missing NXDOMAIN DNS reject rule for block custom rule-set")
	}
}

func TestDiagnoseRulePriority(t *testing.T) {
	c := &Config{
		Mode:        "rule",
		MainGroup:   "proxy",
		GlobalGroup: "proxy",
		Rules: []Rule{
			{Name: "AI", Outbound: "ai", Pin: true, DomainSuffix: []string{"openai.com"}},
			{Name: "Work", Outbound: "direct", DomainKeyword: []string{"corp"}},
		},
		Devices: []Device{
			{Name: "TV", IP: "192.168.1.50", MAC: "aa:bb:cc:00:00:50", Mode: "global", Group: "ai"},
			{Name: "Mac", IP: "192.168.1.60", Mode: "intl", Group: "ai"},
		},
	}
	c.LAN.CIDR = []string{"192.168.1.0/24"}
	if _, out := diagnoseRule(c, "api.openai.com", nil, "192.168.1.50", "", false); out != "ai" {
		t.Fatalf("pin rule should match ai, got %s", out)
	}
	if _, out := diagnoseRule(c, "my.corp.net", nil, "192.168.1.10", "", false); out != "direct" {
		t.Fatalf("keyword rule should match direct, got %s", out)
	}
	if _, out := diagnoseRule(c, "example.com", nil, "192.168.1.10", "", true); out != "direct" {
		t.Fatalf("cn IP should route direct, got %s", out)
	}
	if _, out := diagnoseRule(c, "example.com", nil, "192.168.1.60", "", false); out != "ai" {
		t.Fatalf("intl device foreign traffic should route ai, got %s", out)
	}
	if _, out := diagnoseRule(c, "example.com", nil, "192.168.1.10", "", false); out != "proxy" {
		t.Fatalf("fallback should route main_group, got %s", out)
	}
}

func TestNotifyPayloadAndDelivery(t *testing.T) {
	var gotBody []byte
	var gotCT string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	nm := newNotifyMgr(nil)
	prov, err := nm.send(ts.URL+"/bark/key", "标题", "内容")
	if err != nil || prov != "Bark" {
		t.Fatalf("send failed: prov=%s err=%v", prov, err)
	}
	if !strings.Contains(gotCT, "application/json") {
		t.Fatalf("unexpected content-type: %s", gotCT)
	}
	var m map[string]string
	if err := json.Unmarshal(gotBody, &m); err != nil || m["title"] != "标题" || m["body"] != "内容" {
		t.Fatalf("unexpected payload: %s", string(gotBody))
	}
	if !nm.allow("k1") || nm.allow("k1") {
		t.Fatalf("expected 30s dedup to block immediate duplicate")
	}
}
