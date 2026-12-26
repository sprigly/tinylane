package main

// 订阅：面板订阅地址（Clash YAML / Base64 分享链接 / 明文分享链接 / sing-box JSON）→ 节点。
// 规则：订阅只替换「自己导入的节点」（source = sub:<名称>；第一个订阅也接管 M1 的 source=clash），手动节点永久保留；
// 同名节点保留用户设过的 mtu_fix；更新后组里不存在的手选成员自动移除（组被删空且没有名称筛选则拒绝应用）；
// M7：名称像「官网 / 客服 / 剩余流量」的信息条目按 import_exclude 过滤；内核不支持的类型汇总成「跳过 N 个 xxx」。

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func parseSubscription(data []byte) ([]Node, []string, string, error) {
	s := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	if s == "" {
		return nil, nil, "", fmt.Errorf("订阅内容为空")
	}
	if strings.Contains(s, "proxies:") {
		n, w, err := importClashData([]byte(s))
		return n, w, "Clash YAML", err
	}
	if strings.HasPrefix(s, "{") {
		n, w, err := importSingBoxJSON([]byte(s))
		return n, w, "sing-box JSON", err
	}
	format := "分享链接"
	if !strings.Contains(s, "://") {
		dec, err := b64any(s)
		if err != nil {
			return nil, nil, "", fmt.Errorf("无法识别订阅格式（不是 Clash YAML / sing-box JSON / Base64）")
		}
		s = string(dec)
		format = "Base64 分享链接"
	}
	var nodes []Node
	var warns []string
	skip := skipCounter{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "://") {
			continue
		}
		n, err := linkToNode(line)
		if err != nil {
			if us, ok := err.(unsupportedScheme); ok {
				skip[string(us)]++
				continue
			}
			warns = append(warns, err.Error())
			continue
		}
		nodes = append(nodes, n)
	}
	warns = append(skip.warns(), warns...)
	if len(nodes) == 0 {
		return nil, warns, format, fmt.Errorf("没有解析出任何节点")
	}
	return dedupeNames(nodes), warns, format, nil
}

func dedupeNames(nodes []Node) []Node {
	seen := map[string]int{}
	for i := range nodes {
		n := nodes[i].Name
		if seen[n] > 0 {
			nodes[i].Name = fmt.Sprintf("%s %d", n, seen[n]+1)
		}
		seen[n]++
	}
	return nodes
}

func b64any(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("base64 解码失败")
}

func importSingBoxJSON(data []byte) ([]Node, []string, error) {
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	var out []Node
	var warns []string
	skip := skipCounter{}
	for _, ob := range append(doc.Outbounds, doc.Endpoints...) {
		t, _ := ob["type"].(string)
		switch t {
		case "hysteria2", "vless", "vmess", "trojan", "shadowsocks", "tuic", "anytls", "socks", "http", "wireguard":
		case "direct", "block", "dns", "selector", "urltest":
			continue
		default:
			skip[t]++
			continue
		}
		name, _ := ob["tag"].(string)
		delete(ob, "tag")
		delete(ob, "detour")
		if name == "" {
			warns = append(warns, "跳过没有 tag 的出站")
			continue
		}
		out = append(out, Node{Name: name, Outbound: ob})
	}
	return dedupeNames(out), append(skip.warns(), warns...), nil
}

type unsupportedScheme string

func (u unsupportedScheme) Error() string { return "不支持的链接类型 " + string(u) + "://" }

// linkToNode：分享链接 → Clash 风格 map → clashToSB（复用同一套转换，行为和 import-clash 一致）
func linkToNode(link string) (Node, error) {
	p, err := linkToClash(link)
	if err != nil {
		return Node{}, err
	}
	ob, _, err := clashToSB(p)
	if err != nil {
		return Node{}, fmt.Errorf("%s：%v", p["name"], err)
	}
	return Node{Name: str(p, "name"), CertFP: certFP(p), Outbound: ob}, nil
}

// normalizeHy2MultiPortURL：兼容 hy2://pass@host:20000-40000/?... 或 host:443,20000-40000 写法，
// 先抽出完整多端口串并把 authority 里的端口替换成首个合法端口号，避免 url.Parse 报 invalid port。
func normalizeHy2MultiPortURL(link string) (string, string) {
	schemeEnd := strings.Index(link, "://")
	if schemeEnd < 0 {
		return link, ""
	}
	rest := link[schemeEnd+3:]
	authEnd := strings.IndexAny(rest, "/?#")
	auth := rest
	tail := ""
	if authEnd >= 0 {
		auth, tail = rest[:authEnd], rest[authEnd:]
	}
	userPrefix := ""
	hostPort := auth
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		userPrefix = auth[:at+1]
		hostPort = auth[at+1:]
	}
	// IPv6 字面量用 ]: 分隔，否则用最后一个 :
	colon := -1
	if strings.HasPrefix(hostPort, "[") {
		if rb := strings.Index(hostPort, "]:"); rb >= 0 {
			colon = rb + 1
		}
	} else {
		colon = strings.LastIndex(hostPort, ":")
	}
	if colon < 0 {
		return link, ""
	}
	host, pspec := hostPort[:colon], hostPort[colon+1:]
	if !strings.ContainsAny(pspec, "-,/") {
		return link, ""
	}
	_, first := parseHy2Ports(pspec)
	if first <= 0 {
		return link, ""
	}
	return link[:schemeEnd+3] + userPrefix + host + ":" + strconv.Itoa(first) + tail, pspec
}

// parseWireGuardConf：解析标准 WireGuard INI 配置（如 Cloudflare WARP / 家宽 WireGuard .conf）。
func parseWireGuardConf(text, nameOverride string) (Node, error) {
	sec := ""
	kv := map[string]string{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if sec != "" {
			kv[sec+"."+key] = val
		}
		if _, exists := kv[key]; !exists {
			kv[key] = val
		}
	}
	ep := firstNonEmpty(kv["peer.endpoint"], kv["endpoint"])
	if ep == "" {
		return Node{}, fmt.Errorf("WireGuard 配置缺少 [Peer] Endpoint（格式：主机:端口）")
	}
	host, port, err := splitHostPort(ep)
	if err != nil {
		return Node{}, fmt.Errorf("WireGuard Endpoint 无效：%v", err)
	}
	priv := firstNonEmpty(kv["interface.privatekey"], kv["privatekey"])
	pub := firstNonEmpty(kv["peer.publickey"], kv["publickey"])
	if priv == "" || pub == "" {
		return Node{}, fmt.Errorf("WireGuard 配置缺少 PrivateKey 或 PublicKey")
	}
	nm := strings.TrimSpace(nameOverride)
	if nm == "" {
		nm = fmt.Sprintf("WG-%s:%d", host, port)
	}
	p := map[string]any{
		"type":        "wireguard",
		"name":        nm,
		"server":      host,
		"port":        port,
		"private-key": priv,
		"public-key":  pub,
	}
	if addr := firstNonEmpty(kv["interface.address"], kv["address"]); addr != "" {
		p["address"] = addr
	}
	if psk := firstNonEmpty(kv["peer.presharedkey"], kv["presharedkey"]); psk != "" {
		p["pre-shared-key"] = psk
	}
	if res := firstNonEmpty(kv["interface.reserved"], kv["peer.reserved"], kv["reserved"]); res != "" {
		p["reserved"] = res
	}
	if mtu := firstNonEmpty(kv["interface.mtu"], kv["mtu"]); mtu != "" {
		if m, err := strconv.Atoi(mtu); err == nil && m >= 576 {
			p["mtu"] = m
		}
	}
	ob, _, err := clashToSB(p)
	if err != nil {
		return Node{}, err
	}
	return Node{Name: nm, Outbound: ob}, nil
}

func linkToClash(link string) (map[string]any, error) {
	scheme, _, _ := strings.Cut(link, "://")
	scheme = strings.ToLower(scheme)
	if scheme == "vmess" {
		return vmessToClash(link)
	}
	if scheme == "ss" {
		return ssToClash(link)
	}
	authHy2Ports := ""
	if scheme == "hysteria2" || scheme == "hy2" {
		link, authHy2Ports = normalizeHy2MultiPortURL(link)
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("链接无效：%v", err)
	}
	q := u.Query()
	port, _ := strconv.Atoi(u.Port())
	name := u.Fragment
	if name == "" {
		name = u.Host
	}
	p := map[string]any{"name": name, "server": u.Hostname(), "port": port}
	pass := u.User.Username()
	if pw, ok := u.User.Password(); ok {
		pass += ":" + pw
	}
	if dt := q.Get("detour"); dt != "" {
		p["detour"] = dt
	}
	if v := q.Get("sni"); v != "" {
		p["sni"] = v
	} else if v := q.Get("peer"); v != "" {
		p["sni"] = v
	}
	if q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" || q.Get("allow_insecure") == "1" {
		p["skip-cert-verify"] = true
	}
	if a := q.Get("alpn"); a != "" {
		var l []any
		for _, x := range strings.Split(a, ",") {
			l = append(l, x)
		}
		p["alpn"] = l
	}
	if fp := q.Get("fp"); fp != "" {
		p["client-fingerprint"] = fp
	}
	if v := firstNonEmpty(q.Get("pinSHA256"), q.Get("fingerprint")); len(normFP(v)) == 64 {
		p["fingerprint"] = v // 证书 SHA256 指纹 → 导入时换成公钥固定
	}
	transport := func() {
		switch q.Get("type") {
		case "ws":
			p["network"] = "ws"
			wo := map[string]any{"path": firstNonEmpty(q.Get("path"), "/")}
			if h := q.Get("host"); h != "" {
				wo["headers"] = map[string]any{"Host": h}
			}
			p["ws-opts"] = wo
		case "grpc":
			p["network"] = "grpc"
			p["grpc-opts"] = map[string]any{"grpc-service-name": q.Get("serviceName")}
		case "httpupgrade":
			p["network"] = "httpupgrade"
			p["http-upgrade-opts"] = map[string]any{"path": q.Get("path"), "host": q.Get("host")}
		case "h2", "http":
			p["network"] = "h2"
			ho := map[string]any{}
			if h := q.Get("host"); h != "" {
				ho["host"] = []any{h}
			}
			if pa := q.Get("path"); pa != "" {
				ho["path"] = []any{pa}
			}
			p["h2-opts"] = ho
		case "", "tcp", "raw":
		default:
			p["network"] = q.Get("type")
		}
		switch q.Get("security") {
		case "tls":
			p["tls"] = true
		case "reality":
			p["tls"] = true
			p["reality-opts"] = map[string]any{"public-key": q.Get("pbk"), "short-id": q.Get("sid")}
		}
	}
	switch scheme {
	case "hysteria2", "hy2":
		p["type"] = "hysteria2"
		p["password"] = pass
		if o := q.Get("obfs"); o != "" {
			p["obfs"] = o
			p["obfs-password"] = q.Get("obfs-password")
		}
		if mp := firstNonEmpty(q.Get("mport"), q.Get("ports"), authHy2Ports); mp != "" {
			p["ports"] = mp
		}
		if hi := firstNonEmpty(q.Get("hop_interval"), q.Get("hop-interval")); hi != "" {
			p["hop-interval"] = hi
		}
	case "wireguard", "wg":
		p["type"] = "wireguard"
		p["private-key"] = pass
		p["public-key"] = firstNonEmpty(q.Get("publickey"), q.Get("public_key"), q.Get("public-key"))
		if a := firstNonEmpty(q.Get("address"), q.Get("ip")); a != "" {
			p["address"] = a
		}
		if psk := firstNonEmpty(q.Get("presharedkey"), q.Get("pre_shared_key"), q.Get("pre-shared-key")); psk != "" {
			p["pre-shared-key"] = psk
		}
		if res := q.Get("reserved"); res != "" {
			p["reserved"] = res
		}
		if mtu := q.Get("mtu"); mtu != "" {
			if m, err := strconv.Atoi(mtu); err == nil {
				p["mtu"] = m
			}
		}
	case "vless":
		p["type"] = "vless"
		p["uuid"] = pass
		if f := q.Get("flow"); f != "" {
			p["flow"] = f
		}
		transport()
	case "trojan":
		p["type"] = "trojan"
		p["password"] = pass
		transport()
	case "anytls":
		p["type"] = "anytls"
		p["password"] = pass
		for _, k := range []string{"idle-session-check-interval", "idle-session-timeout", "min-idle-session"} {
			if v := q.Get(k); v != "" {
				p[k] = v
			}
		}
	case "tuic":
		p["type"] = "tuic"
		p["uuid"] = u.User.Username()
		p["password"], _ = u.User.Password()
		if cc := q.Get("congestion_control"); cc != "" {
			p["congestion-controller"] = cc
		}
		if m := q.Get("udp_relay_mode"); m != "" {
			p["udp-relay-mode"] = m
		}
	case "socks5", "socks":
		p["type"] = "socks5"
		un := u.User.Username()
		pw, hasPW := u.User.Password()
		if un != "" && !hasPW {
			// Shadowrocket 格式：socks://base64(user:pass)@host:port
			if raw, derr := b64any(un); derr == nil {
				if uu, pp, ok := strings.Cut(string(raw), ":"); ok {
					un, pw = uu, pp
				}
			}
		}
		if un != "" {
			p["username"] = un
		}
		if pw != "" {
			p["password"] = pw
		}
	case "http", "https":
		p["type"] = scheme
		if un := u.User.Username(); un != "" {
			p["username"] = un
		}
		if pw, ok := u.User.Password(); ok && pw != "" {
			p["password"] = pw
		}
	default:
		return nil, unsupportedScheme(scheme)
	}
	return p, nil
}

func vmessToClash(link string) (map[string]any, error) {
	b, err := b64any(strings.TrimPrefix(link, "vmess://"))
	if err != nil {
		return nil, fmt.Errorf("vmess 链接 base64 无效")
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("vmess 链接 JSON 无效")
	}
	p := map[string]any{"type": "vmess", "name": str(v, "ps"), "server": str(v, "add"), "port": num(v, "port"),
		"uuid": str(v, "id"), "alterId": num(v, "aid"), "cipher": firstNonEmpty(str(v, "scy"), "auto")}
	if p["name"] == "" {
		p["name"] = str(v, "add")
	}
	if str(v, "tls") == "tls" {
		p["tls"] = true
		if s := firstNonEmpty(str(v, "sni"), str(v, "host")); s != "" {
			p["sni"] = s
		}
	}
	switch str(v, "net") {
	case "ws":
		p["network"] = "ws"
		wo := map[string]any{"path": firstNonEmpty(str(v, "path"), "/")}
		if h := str(v, "host"); h != "" {
			wo["headers"] = map[string]any{"Host": h}
		}
		p["ws-opts"] = wo
	case "grpc":
		p["network"] = "grpc"
		p["grpc-opts"] = map[string]any{"grpc-service-name": str(v, "path")}
	case "", "tcp":
	default:
		return nil, fmt.Errorf("vmess %s：不支持的传输 %s", p["name"], str(v, "net"))
	}
	return p, nil
}

func ssToClash(link string) (map[string]any, error) {
	rest := strings.TrimPrefix(link, "ss://")
	name := ""
	if i := strings.Index(rest, "#"); i >= 0 {
		name, _ = url.PathUnescape(rest[i+1:])
		rest = rest[:i]
	}
	var plugin string
	if i := strings.Index(rest, "?"); i >= 0 {
		q, _ := url.ParseQuery(rest[i+1:])
		plugin = q.Get("plugin")
		rest = strings.TrimSuffix(rest[:i], "/")
	}
	var userinfo, hostport string
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		userinfo, hostport = rest[:at], rest[at+1:]
		if dec, err := b64any(userinfo); err == nil && strings.Contains(string(dec), ":") {
			userinfo = string(dec)
		} else {
			userinfo, _ = url.PathUnescape(userinfo)
		}
	} else {
		dec, err := b64any(rest)
		if err != nil {
			return nil, fmt.Errorf("ss 链接无效")
		}
		at := strings.LastIndex(string(dec), "@")
		if at < 0 {
			return nil, fmt.Errorf("ss 链接无效")
		}
		userinfo, hostport = string(dec[:at]), string(dec[at+1:])
	}
	method, pass, ok := strings.Cut(userinfo, ":")
	h, pt, err := splitHostPort(hostport)
	if !ok || err != nil {
		return nil, fmt.Errorf("ss 链接无效")
	}
	if name == "" {
		name = hostport
	}
	p := map[string]any{"type": "ss", "name": name, "server": h, "port": pt, "cipher": method, "password": pass}
	if plugin != "" { // SIP003：obfs-local;obfs=http;obfs-host=x / v2ray-plugin;tls;host=x;path=/p
		parts := strings.Split(plugin, ";")
		opts := map[string]any{}
		for _, kv := range parts[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				opts[k] = true
				continue
			}
			opts[k] = v
		}
		switch parts[0] {
		case "obfs-local", "simple-obfs":
			p["plugin"] = "obfs"
			p["plugin-opts"] = map[string]any{"mode": opts["obfs"], "host": opts["obfs-host"]}
		case "v2ray-plugin":
			p["plugin"] = "v2ray-plugin"
			o := map[string]any{"mode": firstNonEmpty(fmt.Sprint(opts["mode"]), "websocket"), "tls": opts["tls"] == true}
			if opts["mode"] == nil {
				o["mode"] = "websocket"
			}
			if h, ok := opts["host"].(string); ok {
				o["host"] = h
			}
			if pa, ok := opts["path"].(string); ok {
				o["path"] = pa
			}
			p["plugin-opts"] = o
		default:
			return nil, fmt.Errorf("ss %s：不支持的插件 %s", name, parts[0])
		}
	}
	return p, nil
}

func splitHostPort(s string) (string, int, error) {
	u, err := url.Parse("x://" + s)
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(u.Port())
	return u.Hostname(), p, err
}

// ---------------- 订阅管理 ----------------

type subInfo struct {
	Up     int64  `json:"up,omitempty"`
	Down   int64  `json:"down,omitempty"`
	Total  int64  `json:"total,omitempty"`
	Expire int64  `json:"expire,omitempty"`
	Note   string `json:"note,omitempty"`
	Has    bool   `json:"-"`
}

var (
	reSubPair = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*([TGMK])I?B?\s*/\s*(\d+(?:\.\d+)?)\s*([TGMK])I?B?`)
	reSubRem  = regexp.MustCompile(`(?i)(?:剩余流量|剩余|traffic)[^0-9]{0,8}(\d+(?:\.\d+)?)\s*([TGMK])I?B?`)
	reSubExp  = regexp.MustCompile(`(?i)(?:到期|过期|expire)[^0-9]{0,12}(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})`)
)

func unitBytes(v float64, u string) int64 {
	switch strings.ToUpper(u) {
	case "T":
		return int64(v * 1024 * 1024 * 1024 * 1024)
	case "G":
		return int64(v * 1024 * 1024 * 1024)
	case "M":
		return int64(v * 1024 * 1024)
	case "K":
		return int64(v * 1024)
	}
	return int64(v)
}

// mergeSubInfoFromNodes：当机场未返回 Subscription-Userinfo 响应头时，从被过滤掉的信息节点名里兜底提取流量与到期时间。
func mergeSubInfoFromNodes(si *subInfo, filtered []string) {
	if si == nil || len(filtered) == 0 {
		return
	}
	for _, s := range filtered {
		if si.Total == 0 {
			if m := reSubPair.FindStringSubmatch(s); m != nil {
				a, err1 := strconv.ParseFloat(m[1], 64)
				b, err2 := strconv.ParseFloat(m[3], 64)
				if err1 == nil && err2 == nil && b > 0 {
					si.Down = unitBytes(a, m[2])
					si.Total = unitBytes(b, m[4])
					si.Has = true
				}
			}
		}
		if si.Total == 0 && si.Note == "" {
			if m := reSubRem.FindStringSubmatch(s); m != nil {
				si.Note = fmt.Sprintf("剩余流量 %s %sB", m[1], strings.ToUpper(m[2]))
				si.Has = true
			}
		}
		if si.Expire == 0 {
			if m := reSubExp.FindStringSubmatch(s); m != nil {
				y, _ := strconv.Atoi(m[1])
				mo, _ := strconv.Atoi(m[2])
				da, _ := strconv.Atoi(m[3])
				if y >= 2020 && mo >= 1 && mo <= 12 && da >= 1 && da <= 31 {
					si.Expire = time.Date(y, time.Month(mo), da, 23, 59, 59, 0, cst).Unix()
					si.Has = true
				}
			}
		}
	}
}

// parseSubUserinfo：解析标准机场响应头 Subscription-Userinfo: upload=1; download=2; total=3; expire=4
func parseSubUserinfo(hdr string) subInfo {
	var si subInfo
	for _, part := range strings.Split(hdr, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || f < 0 {
			continue
		}
		n := int64(f)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			si.Up, si.Has = n, true
		case "download":
			si.Down, si.Has = n, true
		case "total":
			si.Total, si.Has = n, true
		case "expire":
			si.Expire, si.Has = n, true
		}
	}
	return si
}

type SubDiff struct {
	Format   string   `json:"format"`
	Added    []string `json:"added"`
	Removed  []string `json:"removed"`
	Changed  []string `json:"changed"`
	Kept     []string `json:"kept"`     // 手动/其他订阅节点，保留
	Pruned   []string `json:"pruned"`   // 将从组里移除的手选成员（组/节点）
	Filtered []string `json:"filtered"` // M7：按名称过滤掉的信息条目（官网 / 客服 / 剩余流量…）
	Warns    []string `json:"warns"`
	Total    int      `json:"total"`
	Info     *subInfo `json:"info,omitempty"`
}

type pendingSub struct {
	nodes []Node
	info  subInfo
	at    time.Time
}

type subLive struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type SubManager struct {
	d           *Daemon
	mu          sync.Mutex
	pending     map[string]pendingSub
	lastTry     map[string]time.Time
	lastQuotaAt time.Time
	quotaBusy   bool

	// 订阅本地实时增量统计（内核按节点累计字节 → 按订阅归属实时累加，机场流量头变化后自动校准归零）
	liveMu    sync.Mutex
	outFn     func() map[string][2]int64
	lastOut   map[string][2]int64
	liveDelta map[string][2]int64
	liveAt    time.Time
}

func newSubManager(d *Daemon) *SubManager {
	s := &SubManager{
		d:         d,
		pending:   map[string]pendingSub{},
		lastTry:   map[string]time.Time{},
		lastOut:   map[string][2]int64{},
		liveDelta: map[string][2]int64{},
	}
	if d != nil {
		s.outFn = func() map[string][2]int64 {
			return rdnsOutTraffic(filepath.Join(d.workDir, rdnsSock))
		}
	}
	return s
}

func nodeSubMap(c *Config) map[string]string {
	out := map[string]string{}
	if c == nil || len(c.Subs) == 0 {
		return out
	}
	first := c.Subs[0].Name
	valid := make(map[string]bool, len(c.Subs))
	for _, sb := range c.Subs {
		valid[sb.Name] = true
	}
	for _, n := range c.Nodes {
		if strings.HasPrefix(n.Source, "sub:") {
			sn := strings.TrimPrefix(n.Source, "sub:")
			if valid[sn] {
				out[n.Name] = sn
			}
		} else if n.Source == "clash" && first != "" {
			out[n.Name] = first
		}
	}
	return out
}

func (s *SubManager) pollLiveLocked(force bool) {
	if s.outFn == nil {
		return
	}
	if !force && !s.liveAt.IsZero() && time.Since(s.liveAt) < 1500*time.Millisecond {
		return
	}
	cur := s.outFn()
	if cur == nil {
		return
	}
	var c *Config
	if s.d != nil {
		c = s.d.conf()
	}
	ns := nodeSubMap(c)
	for tag, v := range cur {
		prev, had := s.lastOut[tag]
		var du, dd int64
		if had {
			if v[0] >= prev[0] {
				du = v[0] - prev[0]
			} else {
				du = v[0] // 内核重启计数归零，直接取新值
			}
			if v[1] >= prev[1] {
				dd = v[1] - prev[1]
			} else {
				dd = v[1]
			}
		} else {
			du, dd = v[0], v[1]
		}
		if du > 0 || dd > 0 {
			if sn := ns[tag]; sn != "" {
				d0 := s.liveDelta[sn]
				s.liveDelta[sn] = [2]int64{d0[0] + du, d0[1] + dd}
			}
		}
	}
	s.lastOut = cur
	s.liveAt = time.Now()
}

func (s *SubManager) PollLive() {
	s.liveMu.Lock()
	s.pollLiveLocked(false)
	s.liveMu.Unlock()
}

func (s *SubManager) LiveSnapshot() map[string]subLive {
	s.liveMu.Lock()
	s.pollLiveLocked(false)
	out := make(map[string]subLive, len(s.liveDelta))
	for k, v := range s.liveDelta {
		if v[0] > 0 || v[1] > 0 {
			out[k] = subLive{Up: v[0], Down: v[1]}
		}
	}
	s.liveMu.Unlock()
	return out
}

// Calibrate：机场返回了更新后的已用流量后，先把截至此刻的本地字节纳入基线，再把该订阅未校准增量归零。
func (s *SubManager) Calibrate(subName string) {
	if subName == "" {
		return
	}
	s.liveMu.Lock()
	s.pollLiveLocked(true)
	delete(s.liveDelta, subName)
	s.liveMu.Unlock()
}

func (s *SubManager) DropLive(subName string) {
	s.liveMu.Lock()
	delete(s.liveDelta, subName)
	s.liveMu.Unlock()
}

func subOwner(idx int, name string) func(Node) bool {
	return func(n Node) bool {
		return n.Source == "sub:"+name || (idx == 0 && n.Source == "clash")
	}
}

func (s *SubManager) fetch(sub Sub, ua string) ([]byte, error) {
	data, _, err := s.fetchWithInfo(sub, ua)
	return data, err
}

func (s *SubManager) fetchWithInfo(sub Sub, ua string) ([]byte, subInfo, error) {
	c := s.d.conf()
	dns := c.DNS.CN[0]
	try := func(hc *http.Client) ([]byte, subInfo, error) {
		req, _ := http.NewRequest("GET", sub.URL, nil)
		req.Header.Set("User-Agent", ua)
		resp, err := hc.Do(req)
		if err != nil {
			return nil, subInfo{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, subInfo{}, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		si := parseSubUserinfo(resp.Header.Get("Subscription-Userinfo"))
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return b, si, err
	}
	data, si, err := try(httpClientDirect(dns))
	if err == nil {
		return data, si, nil
	}
	if c.MixedListen != "" { // 直连失败 → 经代理再试
		px, _ := url.Parse("http://" + c.MixedListen)
		hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true}}
		if d2, si2, err2 := try(hc); err2 == nil {
			return d2, si2, nil
		}
	}
	return nil, subInfo{}, err
}

// Preview：下载 + 解析 + 计算差异，结果暂存，Apply 时使用。
func (s *SubManager) Preview(idx int) (*SubDiff, error) {
	c := s.d.conf()
	if idx < 0 || idx >= len(c.Subs) {
		return nil, fmt.Errorf("订阅不存在")
	}
	sub := c.Subs[idx]
	// 先按 Clash 客户端请求；有的面板（如 Marzneshin）对 clash.meta 只回一个空模板 → 再按通用客户端要分享链接
	uas := []string{"clash.meta", "v2rayN/6.0"}
	if sub.UA != "" {
		uas = []string{sub.UA}
	}
	var nodes []Node
	var warns []string
	var format string
	var info subInfo
	var err error
	for i, ua := range uas {
		var data []byte
		var si subInfo
		data, si, err = s.fetchWithInfo(sub, ua)
		if err != nil {
			err = fmt.Errorf("下载订阅失败：%v", err)
			continue
		}
		if si.Has {
			info = si
		}
		nodes, warns, format, err = parseSubscription(data)
		if err == nil && len(nodes) > 0 {
			if i > 0 {
				warns = append(warns, "「"+uas[0]+"」请求没有返回节点，已改用「"+ua+"」（分享链接格式）")
			}
			break
		}
		if err == nil {
			err = fmt.Errorf("订阅里没有节点")
		}
	}
	if err != nil {
		return nil, err
	}
	nodes, filtered := filterInfoNodes(nodes, c.importExclude())
	mergeSubInfoFromNodes(&info, filtered)
	if len(nodes) == 0 {
		return nil, fmt.Errorf("订阅里只有信息条目，没有可用节点")
	}
	for i := range nodes {
		nodes[i].Source = "sub:" + sub.Name
	}
	warns = append(warns, resolvePins(nodes, c.Nodes, c.DNS.CN[0])...)
	diff, merged := diffSub(c, idx, nodes)
	if warns == nil {
		warns = []string{}
	}
	if filtered == nil {
		filtered = []string{}
	}
	diff.Format, diff.Warns, diff.Filtered = format, warns, filtered
	if info.Has {
		ic := info
		diff.Info = &ic
		// 即使节点无变化未点「应用」，也立即把最新流量/到期信息落盘（纯元数据不重载内核）
		if err := s.d.applyEdit(applyOpts{metaOnly: true}, func(m map[string]any) error {
			var subs []Sub
			b, _ := json.Marshal(m["subscriptions"])
			json.Unmarshal(b, &subs)
			for i := range subs {
				if subs[i].Name == sub.Name {
					subs[i].SubUp = info.Up
					subs[i].SubDown = info.Down
					subs[i].SubTotal = info.Total
					subs[i].SubExpire = info.Expire
					subs[i].SubNote = info.Note
				}
			}
			m["subscriptions"] = subs
			return nil
		}); err == nil && (info.Up != sub.SubUp || info.Down != sub.SubDown) {
			s.Calibrate(sub.Name)
		}
	}
	_ = merged
	s.mu.Lock()
	s.pending[sub.Name] = pendingSub{nodes: nodes, info: info, at: time.Now()}
	s.mu.Unlock()
	return diff, nil
}

func diffSub(c *Config, idx int, imported []Node) (*SubDiff, []Node) {
	sub := c.Subs[idx]
	own := subOwner(idx, sub.Name)
	old := map[string]Node{}
	for _, n := range c.Nodes {
		if own(n) {
			old[n.Name] = n
		}
	}
	d := &SubDiff{Added: []string{}, Removed: []string{}, Changed: []string{}, Kept: []string{}, Pruned: []string{}, Filtered: []string{}}
	merged := mergeSub(c.Nodes, imported, own, sub.Name)
	newNames := map[string]bool{}
	for _, n := range merged {
		newNames[n.Name] = true
	}
	for _, n := range imported {
		o, ok := old[n.Name]
		if !ok {
			d.Added = append(d.Added, n.Name)
		} else if !reflect.DeepEqual(normJSON(o.Outbound), normJSON(n.Outbound)) {
			d.Changed = append(d.Changed, n.Name)
		}
	}
	for name := range old {
		if !newNames[name] {
			d.Removed = append(d.Removed, name)
		}
	}
	for _, n := range c.Nodes {
		if !own(n) {
			d.Kept = append(d.Kept, n.Name)
		}
	}
	for _, g := range c.Groups {
		for _, m := range g.Members {
			if _, isGroup := groupNames(c)[m]; !newNames[m] && !isGroup && m != "direct" && m != "block" {
				d.Pruned = append(d.Pruned, g.Name+" / "+m)
			}
		}
	}
	d.Total = len(imported)
	return d, merged
}

func groupNames(c *Config) map[string]bool {
	m := map[string]bool{}
	for _, g := range c.Groups {
		m[g.Name] = true
	}
	return m
}

func normJSON(v any) any {
	b, _ := json.Marshal(v)
	var o any
	json.Unmarshal(b, &o)
	return o
}

func mergeSub(old []Node, imported []Node, own func(Node) bool, subName string) []Node {
	prev := map[string]Node{}
	others := map[string]bool{}
	for _, n := range old {
		if own(n) {
			prev[n.Name] = n
		} else {
			others[n.Name] = true
		}
	}
	var out []Node
	for _, n := range imported {
		if others[n.Name] { // 和手动节点重名：改名，绝不覆盖手动节点
			n.Name = n.Name + " · " + subName
		}
		if p, ok := prev[n.Name]; ok {
			n.MTUFix = p.MTUFix
			if n.Detour() == "" && p.Detour() != "" && n.Outbound != nil {
				n.Outbound["detour"] = p.Detour()
			}
		}
		out = append(out, n)
	}
	// 保持原来非订阅节点的位置在后面
	for _, n := range old {
		if !own(n) {
			out = append(out, n)
		}
	}
	return out
}

// Apply：把 Preview 暂存的节点合并进配置并热重载。
func (s *SubManager) Apply(idx int, auto bool) (*SubDiff, error) {
	c := s.d.conf()
	if idx < 0 || idx >= len(c.Subs) {
		return nil, fmt.Errorf("订阅不存在")
	}
	sub := c.Subs[idx]
	s.mu.Lock()
	p, ok := s.pending[sub.Name]
	s.mu.Unlock()
	if !ok || time.Since(p.at) > 30*time.Minute {
		return nil, fmt.Errorf("请先点「立即更新」获取订阅（预览已过期）")
	}
	diff, _ := diffSub(c, idx, p.nodes)
	desc := fmt.Sprintf("订阅「%s」已更新：+%d −%d ~%d（共 %d 节点）", sub.Name, len(diff.Added), len(diff.Removed), len(diff.Changed), diff.Total)
	if auto {
		desc = "（自动）" + desc
	}
	err := s.d.applyEdit(applyOpts{desc: desc}, func(m map[string]any) error {
		var cur Config
		b, _ := json.Marshal(m)
		json.Unmarshal(b, &cur)
		// 找回 idx 对应订阅（按名称）
		si := -1
		for i, x := range cur.Subs {
			if x.Name == sub.Name {
				si = i
			}
		}
		if si < 0 {
			return fmt.Errorf("订阅已被删除")
		}
		merged := mergeSub(cur.Nodes, p.nodes, subOwner(si, sub.Name), sub.Name)
		names := map[string]bool{"direct": true, "block": true}
		for _, n := range merged {
			names[n.Name] = true
		}
		for _, g := range cur.Groups {
			names[g.Name] = true
		}
		for i := range cur.Groups {
			var keep []string
			for _, mb := range cur.Groups[i].Members {
				if names[mb] {
					keep = append(keep, mb)
				}
			}
			if len(keep) == 0 && strings.TrimSpace(cur.Groups[i].Filter) == "" {
				return fmt.Errorf("更新后组「%s」没有任何成员，已拒绝应用", cur.Groups[i].Name)
			}
			if keep == nil {
				keep = []string{}
			}
			cur.Groups[i].Members = keep
		}
		cur.Subs[si].Updated = time.Now().In(cst).Format("2006-01-02 15:04")
		cur.Subs[si].Count = len(p.nodes)
		cur.Subs[si].LastErr = ""
		if p.info.Has {
			cur.Subs[si].SubUp = p.info.Up
			cur.Subs[si].SubDown = p.info.Down
			cur.Subs[si].SubTotal = p.info.Total
			cur.Subs[si].SubExpire = p.info.Expire
			cur.Subs[si].SubNote = p.info.Note
		}
		m["nodes"] = merged
		m["groups"] = cur.Groups
		m["subscriptions"] = cur.Subs
		return nil
	})
	if err != nil {
		return nil, err
	}
	if p.info.Has && (p.info.Up != sub.SubUp || p.info.Down != sub.SubDown) {
		s.Calibrate(sub.Name)
	}
	s.mu.Lock()
	delete(s.pending, sub.Name)
	s.mu.Unlock()
	return diff, nil
}

func (s *SubManager) setErr(name, msg string) {
	s.d.applyEdit(applyOpts{metaOnly: true}, func(m map[string]any) error {
		var subs []Sub
		b, _ := json.Marshal(m["subscriptions"])
		json.Unmarshal(b, &subs)
		for i := range subs {
			if subs[i].Name == name {
				subs[i].LastErr = msg
			}
		}
		m["subscriptions"] = subs
		return nil
	})
}

// 计划更新：weekly = 每周一 08:00（上海），daily = 每天 08:00；失败每小时最多重试一次。
func subDue(sub Sub, now time.Time) bool {
	now = now.In(cst)
	var boundary time.Time
	switch sub.Auto {
	case "daily":
		boundary = time.Date(now.Year(), now.Month(), now.Day(), 8, 0, 0, 0, cst)
		if now.Before(boundary) {
			boundary = boundary.AddDate(0, 0, -1)
		}
	case "weekly":
		wd := (int(now.Weekday()) + 6) % 7 // 周一 = 0
		boundary = time.Date(now.Year(), now.Month(), now.Day(), 8, 0, 0, 0, cst).AddDate(0, 0, -wd)
		if now.Before(boundary) {
			boundary = boundary.AddDate(0, 0, -7)
		}
	default:
		return false
	}
	last, err := time.ParseInLocation("2006-01-02 15:04", sub.Updated, cst)
	return err != nil || last.Before(boundary)
}

// fetchQuotaOnly：极轻量只拉取订阅的流量与到期头（优先 HEAD 零响应体，不支持时回落小 GET），不改节点不重载内核。
func (s *SubManager) fetchQuotaOnly(sub Sub) (subInfo, bool) {
	if strings.TrimSpace(sub.URL) == "" {
		return subInfo{}, false
	}
	c := s.d.conf()
	dns := c.DNS.CN[0]
	ua := sub.UA
	if ua == "" {
		ua = "clash.meta"
	}
	tryReq := func(hc *http.Client, method string) (subInfo, int, error) {
		req, err := http.NewRequest(method, sub.URL, nil)
		if err != nil {
			return subInfo{}, 0, err
		}
		req.Header.Set("User-Agent", ua)
		resp, err := hc.Do(req)
		if err != nil {
			return subInfo{}, 0, err
		}
		defer resp.Body.Close()
		si := parseSubUserinfo(resp.Header.Get("Subscription-Userinfo"))
		if !si.Has && method == "GET" && resp.StatusCode == 200 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
			if nodes, _, _, perr := parseSubscription(b); perr == nil && len(nodes) > 0 {
				var names []string
				for _, nd := range nodes {
					names = append(names, nd.Name)
				}
				mergeSubInfoFromNodes(&si, names)
			}
		}
		return si, resp.StatusCode, nil
	}
	runWithClient := func(hc *http.Client) (subInfo, bool) {
		if si, code, err := tryReq(hc, "HEAD"); err == nil && si.Has {
			return si, true
		} else if err != nil && code == 0 {
			return subInfo{}, false
		}
		if si, code, err := tryReq(hc, "GET"); err == nil && code == 200 && si.Has {
			return si, true
		}
		return subInfo{}, false
	}
	dc := httpClientDirect(dns)
	dc.Timeout = 12 * time.Second
	if si, ok := runWithClient(dc); ok {
		return si, true
	}
	if c.MixedListen != "" {
		px, _ := url.Parse("http://" + c.MixedListen)
		pc := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true}}
		if si, ok := runWithClient(pc); ok {
			return si, true
		}
	}
	return subInfo{}, false
}

// RefreshQuotas：刷新所有订阅的已用流量/到期信息（纯元数据更新，不重载内核）。force=false 时 2 分钟内防抖。
func (s *SubManager) RefreshQuotas(force bool) bool {
	s.mu.Lock()
	if s.quotaBusy || (!force && time.Since(s.lastQuotaAt) < 2*time.Minute) {
		s.mu.Unlock()
		return false
	}
	s.quotaBusy = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.quotaBusy = false
		s.lastQuotaAt = time.Now()
		s.mu.Unlock()
	}()
	c := s.d.conf()
	if len(c.Subs) == 0 {
		return false
	}
	updates := map[string]subInfo{}
	var calibrated []string
	for _, sub := range c.Subs {
		if si, ok := s.fetchQuotaOnly(sub); ok && si.Has {
			if si.Up != sub.SubUp || si.Down != sub.SubDown || si.Total != sub.SubTotal || si.Expire != sub.SubExpire || si.Note != sub.SubNote {
				updates[sub.Name] = si
				if si.Up != sub.SubUp || si.Down != sub.SubDown {
					calibrated = append(calibrated, sub.Name)
				}
			}
		}
	}
	if len(updates) == 0 {
		return false
	}
	err := s.d.applyEdit(applyOpts{metaOnly: true}, func(m map[string]any) error {
		var subs []Sub
		b, _ := json.Marshal(m["subscriptions"])
		json.Unmarshal(b, &subs)
		for i := range subs {
			if si, ok := updates[subs[i].Name]; ok {
				subs[i].SubUp = si.Up
				subs[i].SubDown = si.Down
				subs[i].SubTotal = si.Total
				subs[i].SubExpire = si.Expire
				subs[i].SubNote = si.Note
			}
		}
		m["subscriptions"] = subs
		return nil
	})
	if err == nil {
		for _, nm := range calibrated {
			s.Calibrate(nm)
		}
	}
	return err == nil
}

func (s *SubManager) scheduler() {
	ticks := 0
	for {
		select {
		case <-s.d.ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
		if !s.d.coreUp.Load() {
			continue
		}
		ticks++
		// 每 30 分钟后台静默刷新一次订阅流量头（零节点改动、不重载内核）
		if ticks%3 == 0 {
			s.RefreshQuotas(false)
		}
		c := s.d.conf()
		for i, sub := range c.Subs {
			if !subDue(sub, time.Now()) {
				continue
			}
			s.mu.Lock()
			lt := s.lastTry[sub.Name]
			s.mu.Unlock()
			if time.Since(lt) < time.Hour {
				continue
			}
			s.mu.Lock()
			s.lastTry[sub.Name] = time.Now()
			s.mu.Unlock()
			if _, err := s.Preview(i); err != nil {
				s.d.events.add("sub", fmt.Sprintf("订阅「%s」自动更新失败：%v", sub.Name, err))
				s.setErr(sub.Name, err.Error())
				continue
			}
			if _, err := s.Apply(i, true); err != nil {
				s.d.events.add("sub", fmt.Sprintf("订阅「%s」自动更新未应用：%v", sub.Name, err))
				s.setErr(sub.Name, err.Error())
			}
		}
	}
}
