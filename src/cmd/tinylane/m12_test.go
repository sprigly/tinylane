package main

import (
	"crypto/ed25519"
	"encoding/base64"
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

func TestRenameGroupRefs(t *testing.T) {
	raw := `{
		"main_group":"主线路",
		"global_group":"主线路",
		"dns":{"foreign_detour":"主线路"},
		"groups":[
			{"name":"主线路","label":"旧标签","type":"failover","members":["n1"]},
			{"name":"备用","type":"select","members":["主线路","n1"]}
		],
		"rules":[{"name":"r1","outbound":"主线路","domain":["a.com"]}],
		"rule_sets":[{"name":"rs1","outbound":"主线路","url":"https://x/a.srs"}],
		"devices":[{"name":"d1","ip":"192.168.1.10","mode":"intl","group":"主线路"}]
	}`
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	renameGroupRefs(m, "主线路", "主力出口")
	if m["main_group"] != "主力出口" || m["global_group"] != "主力出口" {
		t.Fatalf("top-level group refs not updated: %v / %v", m["main_group"], m["global_group"])
	}
	if m["dns"].(map[string]any)["foreign_detour"] != "主力出口" {
		t.Fatalf("dns foreign_detour not updated")
	}
	gs := m["groups"].([]any)
	g0 := gs[0].(map[string]any)
	if g0["name"] != "主力出口" || g0["label"] != nil {
		t.Fatalf("group name/label not updated: %+v", g0)
	}
	if gs[1].(map[string]any)["members"].([]any)[0] != "主力出口" {
		t.Fatalf("nested group member not updated")
	}
	if m["rules"].([]any)[0].(map[string]any)["outbound"] != "主力出口" {
		t.Fatalf("rule outbound not updated")
	}
	if m["rule_sets"].([]any)[0].(map[string]any)["outbound"] != "主力出口" {
		t.Fatalf("rule_set outbound not updated")
	}
	if m["devices"].([]any)[0].(map[string]any)["group"] != "主力出口" {
		t.Fatalf("device group not updated")
	}
}

func TestMergeSubInfoFromNodes(t *testing.T) {
	var si subInfo
	mergeSubInfoFromNodes(&si, []string{"剩余流量：85.2 GB", "套餐到期：2027-01-15"})
	if !si.Has || si.Note != "剩余流量 85.2 GB" || si.Expire == 0 {
		t.Fatalf("unexpected fallback subInfo: %+v", si)
	}
	var si2 subInfo
	mergeSubInfoFromNodes(&si2, []string{"已用流量 25.5 GB / 200 GB"})
	if !si2.Has || si2.Total <= si2.Down || si2.Down == 0 {
		t.Fatalf("expected pair quota parse, got %+v", si2)
	}
}

func TestBetaChannelSemverAndTag(t *testing.T) {
	if !isPreTag("v0.5.0-rc1") || !isPreTag("v0.5.0-beta2") || !isPreTag("v0.5.0-m1") {
		t.Fatalf("valid prerelease tags rejected")
	}
	if isPreTag("v0.5.0") || isPreTag("v0.5.0-dirty") {
		t.Fatalf("invalid prerelease tag accepted")
	}
	if !(cmpVer("0.5.0-m1", "0.5.0-beta1") < 0 && cmpVer("0.5.0-beta1", "0.5.0-rc1") < 0 && cmpVer("0.5.0-rc1", "0.5.0") < 0) {
		t.Fatalf("prerelease semver ordering wrong")
	}
	if len(updBetaPubKey) != ed25519.PublicKeySize || updBetaPubKeyB64 == updPubKeyB64 {
		t.Fatalf("beta public key misconfigured")
	}
	// 验证双公钥隔离：测试版私钥签出的包只能用于 prerelease，绝不能通过正式版验签
	stablePub, stablePriv, _ := ed25519.GenerateKey(nil)
	betaPub, betaPriv, _ := ed25519.GenerateKey(nil)
	sums := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  tinylane-0.5.0-linux-arm64\n")
	betaSig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(betaPriv, sums)))
	stableSig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(stablePriv, sums)))
	if err := verifySumsForRelease(sums, betaSig, false, stablePub, betaPub); err == nil {
		t.Fatalf("formal release must reject beta signature")
	}
	if err := verifySumsForRelease(sums, betaSig, true, stablePub, betaPub); err != nil {
		t.Fatalf("prerelease should accept beta signature: %v", err)
	}
	if err := verifySumsForRelease(sums, stableSig, false, stablePub, betaPub); err != nil {
		t.Fatalf("formal release should accept stable signature: %v", err)
	}
	if err := verifySumsForRelease(sums, stableSig, true, stablePub, betaPub); err != nil {
		t.Fatalf("prerelease should also accept stable signature: %v", err)
	}
}

func TestUnlockRegionParsers(t *testing.T) {
	if got := parseNetflixRegion("https://www.netflix.com/jp/title/81280792"); got != "JP" {
		t.Fatalf("expected JP, got %q", got)
	}
	if got := parseNetflixRegion("https://www.netflix.com/hk-en/title/81280792"); got != "HK" {
		t.Fatalf("expected HK, got %q", got)
	}
	if got := parseNetflixRegion("http://www.netflix.com/title/81280792"); got != "US" {
		t.Fatalf("expected US, got %q", got)
	}
	if got := parseLocaleRegion("https://www.disneyplus.com/en-sg/home"); got != "SG" {
		t.Fatalf("expected SG, got %q", got)
	}
	if got := withReg("已解锁", "TW"); got != "已解锁 · TW" {
		t.Fatalf("unexpected withReg: %q", got)
	}
}
