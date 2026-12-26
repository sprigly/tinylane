package main

import (
	"bytes"
	"context"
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

	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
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

func TestDiagnoseRuleSetMatching(t *testing.T) {
	dir := t.TempDir()
	c := &Config{
		Mode:        "rule",
		MainGroup:   "主线路",
		GlobalGroup: "主线路",
		Rules: []Rule{
			{Name: "测速专用", Outbound: "测速", Domain: []string{"speed.cloudflare.com"}},
		},
		CustomRuleSets: []CustomRuleSet{
			{Name: "全屋去广告", URL: "https://example.com/ads.json", Format: "source", Outbound: "block", Update: "daily"},
			{Name: "Meta", URL: "https://example.com/meta.srs", Format: "binary", Outbound: "198节点", Update: "daily"},
		},
	}
	c.RuleSets.Dir = dir
	c.LAN.CIDR = []string{"192.168.1.0/24"}

	// 1. 写入 JSON 源格式广告规则集
	adsPath := customRSPath(c, c.CustomRuleSets[0])
	os.MkdirAll(filepath.Dir(adsPath), 0o755)
	os.WriteFile(adsPath, []byte(`{"version":3,"rules":[{"domain_suffix":["doubleclick.net"]}]}`), 0o644)

	// 2. 用 sing-box 原生 srs.Write 写入真实 .srs 二进制 Meta 规则集
	var metaBuf bytes.Buffer
	if err := srs.Write(&metaBuf, option.PlainRuleSet{
		Rules: []option.HeadlessRule{{
			Type: "default",
			DefaultOptions: option.DefaultHeadlessRule{
				DomainSuffix: []string{"instagram.com", "facebook.com", "meta.com"},
			},
		}},
	}, 3); err != nil {
		t.Fatalf("srs.Write meta failed: %v", err)
	}
	metaPath := customRSPath(c, c.CustomRuleSets[1])
	os.WriteFile(metaPath, metaBuf.Bytes(), 0o644)

	// 3. 写入真实 geosite-cn.srs
	var cnBuf bytes.Buffer
	if err := srs.Write(&cnBuf, option.PlainRuleSet{
		Rules: []option.HeadlessRule{{
			Type: "default",
			DefaultOptions: option.DefaultHeadlessRule{
				DomainSuffix: []string{"bilibili.com"},
			},
		}},
	}, 3); err != nil {
		t.Fatalf("srs.Write geosite-cn failed: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "geosite-cn.srs"), cnBuf.Bytes(), 0o644)

	// 验证精确优先级：自定义规则 > 远程规则集（按顺序）> geosite-cn.srs > geoip-cn > 主线路
	if rule, out := diagnoseRule(c, "speed.cloudflare.com", nil, "", "", false); out != "测速" || !strings.Contains(rule, "测速专用") {
		t.Fatalf("expected custom rule 测速, got %q -> %q", rule, out)
	}
	if rule, out := diagnoseRule(c, "ad.doubleclick.net", nil, "", "", false); out != "block" || !strings.Contains(rule, "全屋去广告") {
		t.Fatalf("expected source ruleset block, got %q -> %q", rule, out)
	}
	if rule, out := diagnoseRule(c, "www.instagram.com", nil, "", "", true); out != "198节点" || !strings.Contains(rule, "Meta") {
		t.Fatalf("expected Meta .srs to match before geoip-cn, got %q -> %q", rule, out)
	}
	if rule, out := diagnoseRule(c, "www.bilibili.com", nil, "", "", false); out != "direct" || !strings.Contains(rule, "geosite-cn") {
		t.Fatalf("expected geosite-cn.srs direct, got %q -> %q", rule, out)
	}
	if _, out := diagnoseRule(c, "example.org", nil, "", "", false); out != "主线路" {
		t.Fatalf("expected fallback 主线路, got %q", out)
	}
}

func TestFetchProgressAndBuiltinRuleURLs(t *testing.T) {
	// 生成合法 .srs 用于测试进度下载与内置更新校验
	var srsBuf bytes.Buffer
	if err := srs.Write(&srsBuf, option.PlainRuleSet{
		Rules: []option.HeadlessRule{{
			Type:           "default",
			DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: []string{"qq.com", "baidu.com"}},
		}},
	}, 3); err != nil {
		t.Fatal(err)
	}
	payload := srsBuf.Bytes()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad.srs":
			w.Write([]byte("<html>not a ruleset</html>"))
		case "/good.srs":
			w.Header().Set("Content-Length", "0") // let server set real length via Write
			w.Header().Del("Content-Length")
			w.Write(payload)
		}
	}))
	defer ts.Close()

	var progCalls int
	var lastGot int64
	got, err := fetchProgress(context.Background(), ts.Client(), ts.URL+"/good.srs", "tinylane-test", 1<<20, func(g, tot, spd int64) {
		progCalls++
		lastGot = g
	})
	if err != nil || !bytes.Equal(got, payload) || progCalls < 2 || lastGot != int64(len(payload)) {
		t.Fatalf("fetchProgress unexpected: err=%v len=%d calls=%d lastGot=%d", err, len(got), progCalls, lastGot)
	}

	// 测试内置规则集：第一个链接是坏文件，自动回落第二个链接并校验成功写入
	dir := t.TempDir()
	c := &Config{}
	c.RuleSets.Dir = dir
	c.RuleSets.GeositeCN = []string{ts.URL + "/bad.srs", ts.URL + "/good.srs"}
	st, used, err := updateOneBuiltinRule(context.Background(), c, "geosite-cn.srs", nil, nil, nil)
	if err != nil || used != ts.URL+"/good.srs" || st.count != 2 {
		t.Fatalf("updateOneBuiltinRule fallback failed: err=%v used=%q st=%+v", err, used, st)
	}
	if !sameURLList(builtinRSDefaults("geosite-cn.srs"), defaultGeositeCNURLs) || sameURLList(c.RuleSets.GeositeCN, defaultGeositeCNURLs) {
		t.Fatalf("builtin default comparison mismatch")
	}
	if calcPct(50, 200) != 25 || calcPct(10, 0) != -1 {
		t.Fatalf("calcPct unexpected")
	}
	if calcPctEst(50, 0, 100) != 50 || calcPctEst(120, 0, 100) != 95 || calcPctEst(50, 200, 100) != 25 {
		t.Fatalf("calcPctEst unexpected")
	}
	if !preferProxyHost("https://raw.githubusercontent.com/a/b") || preferProxyHost("https://testingcf.jsdelivr.net/gh/a/b") {
		t.Fatalf("preferProxyHost unexpected")
	}
	// 验证在线预设清单解析与不安全链接过滤
	cat, err := parsePresetCatalog([]byte(`{
		"version":1,"updated":"2026-12-25",
		"builtin":{"geosite-cn.srs":["https://example.com/cn.srs","javascript:bad"]},
		"presets":[
			{"g":"去广告","lbl":"精简","name":"去广告精简","url":"https://example.com/ad.srs","fmt":"binary","out":"block","upd":"daily"},
			{"g":"恶意","lbl":"bad","name":"bad","url":"ftp://bad.example/x.srs"}
		]
	}`))
	if err != nil || len(cat.Presets) != 1 || cat.Presets[0].Name != "去广告精简" || len(cat.Builtin["geosite-cn.srs"]) != 1 {
		t.Fatalf("parsePresetCatalog unexpected: err=%v cat=%+v", err, cat)
	}
}

func TestChainedDetourSocksAndDNSHostsGen(t *testing.T) {
	// 1. 解析 socks5:// 落地节点并验证导出分享链接往返一致
	nd, err := linkToNode("socks5://alice:s3cr3t@198.51.100.88:1080?detour=%E4%B8%BB%E7%BA%BF%E8%B7%AF#US-Home")
	if err != nil || nd.Name != "US-Home" || nd.Type() != "socks" || nd.Detour() != "主线路" {
		t.Fatalf("socks5 linkToNode unexpected: err=%v nd=%+v", err, nd)
	}
	shared, err := nodeToShareLink(nd)
	if err != nil || !strings.HasPrefix(shared, "socks5://alice:s3cr3t@198.51.100.88:1080") || !strings.Contains(shared, "detour=") {
		t.Fatalf("nodeToShareLink socks5 unexpected: err=%v link=%q", err, shared)
	}
	// 2. 验证 genSB 输出 DNS 乐观缓存、cache_capacity、hosts 服务器及链式落地省略 domain_resolver
	dir := t.TempDir()
	c := &Config{
		Enabled:     true,
		Mode:        "rule",
		MainGroup:   "主线路",
		GlobalGroup: "主线路",
		LogLevel:    "warn",
		TProxyPort:  7893,
		DNSPort:     1053,
		FwMark:      0x7a,
		RouteTable:  100,
		Nodes: []Node{
			{Name: "hk1", Outbound: M{"type": "vless", "server": "hk.example.com", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000000"}},
			nd,
		},
		Groups: []Group{
			{Name: "主线路", Type: "select", Members: []string{"hk1"}},
			{Name: "家宽落地", Type: "select", Members: []string{"US-Home"}},
		},
	}
	c.LAN.Iface = "br-lan"
	c.LAN.CIDR = []string{"192.168.1.0/24"}
	c.ClashAPI.Listen = "127.0.0.1:9090"
	c.ClashAPI.Secret = "secret"
	c.DNS.CN = []string{"223.5.5.5"}
	c.DNS.Foreign = []string{"https://1.1.1.1/dns-query"}
	c.DNS.Detour = "主线路"
	c.DNS.CacheCapacity = 2048
	c.DNS.Hosts = map[string]string{"nas.home": "192.168.1.50", "router.lan": "192.168.1.1"}
	c.RuleSets.Dir = dir
	c.DirectTimeoutS = 15
	c.applyDefaults()
	c.computeEff()
	if err := c.validate(); err != nil {
		t.Fatalf("valid chained detour + hosts config rejected: %v", err)
	}
	data, err := genSB(c)
	if err != nil {
		t.Fatalf("genSB failed: %v", err)
	}
	s := string(data)
	for _, want := range []string{`"optimistic": true`, `"cache_capacity": 2048`, `"tag": "dns-hosts"`, `"nas.home"`, `"192.168.1.50"`, `"detour": "主线路"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %s in generated sing-box config", want)
		}
	}
	// 3. 循环链式代理必须被拦截（节点 -> 组 -> 该节点）
	c.Groups[0].Members = []string{"hk1", "US-Home"}
	c.computeEff()
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "循环") {
		t.Fatalf("expected detour cycle error, got %v", err)
	}
}

func TestHy2PortHoppingAndWireGuardEndpointGen(t *testing.T) {
	// 1. Hysteria2 端口跳跃（authority 区间 + hop_interval）解析与导出往返
	hy, err := linkToNode("hy2://secret-pass@jp.example.com:20000-40000/?sni=jp.example.com&hop_interval=30s#JP-Hop")
	if err != nil || hy.Name != "JP-Hop" || hy.Type() != "hysteria2" {
		t.Fatalf("hy2 multi-port linkToNode failed: err=%v hy=%+v", err, hy)
	}
	if sp, ok := hy.Outbound["server_ports"].([]string); !ok || len(sp) != 1 || sp[0] != "20000:40000" {
		t.Fatalf("hy2 server_ports unexpected: %#v", hy.Outbound["server_ports"])
	}
	if hy.Outbound["hop_interval"] != "30s" {
		t.Fatalf("hy2 hop_interval unexpected: %#v", hy.Outbound["hop_interval"])
	}
	hyLink, err := nodeToShareLink(hy)
	if err != nil || !strings.Contains(hyLink, "mport=20000-40000") || !strings.Contains(hyLink, "hop_interval=30s") {
		t.Fatalf("hy2 nodeToShareLink unexpected: err=%v link=%q", err, hyLink)
	}
	// Clash YAML 端口跳跃（整数 hop-interval 秒）+ WireGuard 导入
	clashYAML := `proxies:
  - {name: "HY2-Clash", type: hysteria2, server: h.example.com, port: 443, ports: "20000-30000,40000", hop-interval: 45, password: pw, sni: h.example.com}
  - {name: "WG-Clash", type: wireguard, server: 162.159.192.1, port: 2408, ip: 172.16.0.2, private-key: "cHJpdmF0ZWtleTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=", public-key: "cHVibGlja2V5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=", reserved: [1, 2, 3], mtu: 1280}
`
	cnodes, _, _, err := parseSubscription([]byte(clashYAML))
	if err != nil || len(cnodes) != 2 {
		t.Fatalf("clash hy2+wg parse failed: err=%v nodes=%+v", err, cnodes)
	}
	if cnodes[0].Outbound["hop_interval"] != "45s" {
		t.Fatalf("clash hy2 hop-interval unexpected: %#v", cnodes[0].Outbound["hop_interval"])
	}
	if cnodes[1].Type() != "wireguard" {
		t.Fatalf("clash wg type unexpected: %+v", cnodes[1])
	}

	// 2. WireGuard .conf 解析 + 分享链接往返 + 链式 detour
	wgConf := `[Interface]
PrivateKey = cHJpdmF0ZWtleTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
Address = 172.16.0.2/32
MTU = 1280
Reserved = 1,2,3

[Peer]
PublicKey = cHVibGlja2V5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=
Endpoint = engage.cloudflareclient.com:2408
`
	wgNode, err := parseWireGuardConf(wgConf, "WARP-WG")
	if err != nil || wgNode.Name != "WARP-WG" || wgNode.Type() != "wireguard" {
		t.Fatalf("parseWireGuardConf failed: err=%v node=%+v", err, wgNode)
	}
	wgNode.Outbound["detour"] = "主线路"
	wgNode.Outbound["listen_port"] = 51820 // 有 detour 时 gen.go 必须自动移除 listen_port
	wgLink, err := nodeToShareLink(wgNode)
	if err != nil || !strings.HasPrefix(wgLink, "wireguard://") || !strings.Contains(wgLink, "publickey=") || !strings.Contains(wgLink, "reserved=1%2C2%2C3") || !strings.Contains(wgLink, "detour=") {
		t.Fatalf("wg nodeToShareLink unexpected: err=%v link=%q", err, wgLink)
	}
	wgRound, err := linkToNode(wgLink)
	if err != nil || wgRound.Type() != "wireguard" || wgRound.Detour() != "主线路" {
		t.Fatalf("wg share link roundtrip failed: err=%v node=%+v", err, wgRound)
	}

	// 3. 验证 genSB 通过 sing-box v1.14.11 真实解析器校验：WireGuard 位于 top-level endpoints 且 listen_port 已剥离
	c := &Config{
		Enabled:     true,
		Mode:        "rule",
		MainGroup:   "主线路",
		GlobalGroup: "主线路",
		LogLevel:    "warn",
		TProxyPort:  7893,
		DNSPort:     1053,
		FwMark:      0x7a,
		RouteTable:  100,
		Nodes:       []Node{hy, wgNode},
		Groups: []Group{
			{Name: "主线路", Type: "select", Members: []string{"JP-Hop"}},
			{Name: "落地", Type: "select", Members: []string{"WARP-WG"}},
		},
	}
	c.LAN.Iface = "br-lan"
	c.LAN.CIDR = []string{"192.168.1.0/24"}
	c.ClashAPI.Listen = "127.0.0.1:9090"
	c.ClashAPI.Secret = "secret"
	c.RuleSets.Dir = t.TempDir()
	c.applyDefaults()
	c.computeEff()
	if err := c.validate(); err != nil {
		t.Fatalf("hy2+wg config validate failed: %v", err)
	}
	data, err := genSB(c)
	if err != nil {
		t.Fatalf("genSB(hy2+wg) failed sing-box 1.14.11 check: %v\n%s", err, string(data))
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	eps, _ := parsed["endpoints"].([]any)
	if len(eps) != 1 {
		t.Fatalf("expected 1 top-level wireguard endpoint, got %#v", parsed["endpoints"])
	}
	ep0, _ := eps[0].(map[string]any)
	if ep0["type"] != "wireguard" || ep0["tag"] != "WARP-WG" || ep0["detour"] != "主线路" {
		t.Fatalf("wireguard endpoint fields unexpected: %#v", ep0)
	}
	if _, hasLP := ep0["listen_port"]; hasLP {
		t.Fatalf("wireguard endpoint with detour must strip listen_port: %#v", ep0)
	}
}

func TestLANProxyAndCNBypassExclude(t *testing.T) {
	dir := t.TempDir()
	// 写入真实二进制 geoip-cn.srs（含腾讯云海外误判段 43.168.0.0/14 与常规国内段 223.5.5.0/24）
	var cnBuf bytes.Buffer
	if err := srs.Write(&cnBuf, option.PlainRuleSet{
		Rules: []option.HeadlessRule{{
			Type: "default",
			DefaultOptions: option.DefaultHeadlessRule{
				IPCIDR: []string{"43.168.0.0/14", "223.5.5.0/24"},
			},
		}},
	}, 3); err != nil {
		t.Fatalf("srs.Write geoip-cn failed: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "geoip-cn.srs"), cnBuf.Bytes(), 0o600)

	c := &Config{
		Enabled:         true,
		Mode:            "rule",
		MainGroup:       "主线路",
		GlobalGroup:     "主线路",
		LogLevel:        "warn",
		TProxyPort:      7893,
		DNSPort:         1053,
		FwMark:          0x7a,
		RouteTable:      100,
		CNBypassExclude: []string{"43.168.0.0/14"},
		LANProxy: LANProxyConf{
			Enabled:  true,
			Port:     7892,
			Username: "home",
			Password: "pw",
		},
		Nodes: []Node{
			{Name: "hk1", Outbound: M{"type": "vless", "server": "hk.example.com", "server_port": 443, "uuid": "00000000-0000-0000-0000-000000000000"}},
		},
		Groups: []Group{
			{Name: "主线路", Type: "select", Members: []string{"hk1"}},
		},
	}
	c.LAN.Iface = "br-lan-nonexistent-test"
	c.LAN.CIDR = []string{"192.168.10.0/24"}
	c.ClashAPI.Listen = "127.0.0.1:9090"
	c.ClashAPI.Secret = "secret"
	c.RuleSets.Dir = dir
	c.applyDefaults()
	c.computeEff()
	if err := c.validate(); err != nil {
		t.Fatalf("valid lan_proxy + cn_bypass_exclude rejected: %v", err)
	}

	// 1. 验证 sing-box 配置：lan-mixed 严格绑定 LAN IP（绝非 0.0.0.0）、含鉴权与排除段路由
	data, err := genSB(c)
	if err != nil {
		t.Fatalf("genSB(lan_proxy+exclude) failed: %v", err)
	}
	s := string(data)
	if strings.Contains(s, `"0.0.0.0"`) {
		t.Fatalf("lan-mixed must NEVER listen on 0.0.0.0")
	}
	for _, want := range []string{`"tag": "lan-mixed"`, `"listen": "192.168.10.1"`, `"listen_port": 7892`, `"username": "home"`, `"43.168.0.0/14"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %s in sing-box config:\n%s", want, s)
		}
	}

	// 2. 验证 nftables：43.168.0.0/14 出现在 nobypass4 集合中（排在 @cn4 直连绕过之前）
	nft := buildNft(c)
	if !strings.Contains(nft, "set nobypass4") || !strings.Contains(nft, "43.168.0.0/14") {
		t.Fatalf("expected 43.168.0.0/14 in nft nobypass4:\n%s", nft)
	}

	// 3. 验证路由诊断：43.168.1.10 跳过 geoip-cn 走主线路，223.5.5.5 仍走 geoip-cn 直连
	rule1, out1, _ := diagnoseRuleEx(c, "overseas.tencent.test", []string{"43.168.1.10"}, "", "", true)
	if out1 != "主线路" || !strings.Contains(rule1, "排除") {
		t.Fatalf("expected excluded IP to route to 主线路, got rule=%q out=%q", rule1, out1)
	}
	_, out2, _ := diagnoseRuleEx(c, "alidns.test", []string{"223.5.5.5"}, "", "", true)
	if out2 != "direct" {
		t.Fatalf("expected normal CN IP to stay direct, got out=%q", out2)
	}

	// 4. 端口冲突与无用户名密码校验
	cBad := *c
	cBad.LANProxy.Port = c.TProxyPort
	if err := cBad.validate(); err == nil {
		t.Fatalf("expected port conflict validation error")
	}
	cBad2 := *c
	cBad2.LANProxy.Username = ""
	cBad2.LANProxy.Password = "only-pw"
	if err := cBad2.validate(); err == nil {
		t.Fatalf("expected username-required validation error")
	}
}
