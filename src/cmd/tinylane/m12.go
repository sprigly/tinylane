package main

// M12 实用增强（零常驻内存增量）：
//   1. 单连接 / 按设备一键断开（POST /conn/close）
//   2. 域名路由诊断：本地 DNS 解析 + 精确规则命中模拟 + 出口节点（POST /diagnose）
//   3. 按需流媒体 / AI 解锁快检：复用 tl-probe，按需点击才探测（POST /node/unlock）
//   4. 极简 Webhook 告警推送：自动适配 Bark / 飞书 / 企微 / 钉钉 / Telegram / ntfy / 通用 JSON（POST /notify/save, /notify/test）

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

func (d *Daemon) baseCtx() context.Context {
	if d != nil && d.ctx != nil {
		return d.ctx
	}
	return context.Background()
}

// renameGroupRefs：重命名策略组时级联更新配置内全部引用（主组、全局组、国外 DNS、规则、规则集、设备、嵌套成员）。
func renameGroupRefs(m map[string]any, oldName, newName string) {
	if m["main_group"] == oldName {
		m["main_group"] = newName
	}
	if m["global_group"] == oldName {
		m["global_group"] = newName
	}
	if dm, ok := m["dns"].(map[string]any); ok && dm["foreign_detour"] == oldName {
		dm["foreign_detour"] = newName
	}
	if gs, ok := m["groups"].([]any); ok {
		for _, g := range gs {
			gm, _ := g.(map[string]any)
			if gm == nil {
				continue
			}
			if gm["name"] == oldName {
				gm["name"] = newName
				delete(gm, "label")
			}
			switch mem := gm["members"].(type) {
			case []any:
				for i, x := range mem {
					if x == oldName {
						mem[i] = newName
					}
				}
			case []string:
				for i, x := range mem {
					if x == oldName {
						mem[i] = newName
					}
				}
			}
		}
	}
	if rs, ok := m["rules"].([]any); ok {
		for _, r := range rs {
			if rm, _ := r.(map[string]any); rm != nil && rm["outbound"] == oldName {
				rm["outbound"] = newName
			}
		}
	}
	if rsets, ok := m["rule_sets"].([]any); ok {
		for _, r := range rsets {
			if rm, _ := r.(map[string]any); rm != nil && rm["outbound"] == oldName {
				rm["outbound"] = newName
			}
		}
	}
	if devs, ok := m["devices"].([]any); ok {
		for _, d := range devs {
			if dm, _ := d.(map[string]any); dm != nil && dm["group"] == oldName {
				dm["group"] = newName
			}
		}
	}
}

func (p *Panel) routesM12() map[string]handler {
	d := p.d
	return map[string]handler{
		"POST /conn/close": func(r *http.Request, in map[string]json.RawMessage) (any, error) {
			if getb(in, "all") {
				if err := d.clash().do("DELETE", "/connections", nil, nil); err != nil {
					return nil, err
				}
				return map[string]int{"closed": -1}, nil
			}
			if id := strings.TrimSpace(gets(in, "id")); id != "" {
				if err := d.clash().do("DELETE", "/connections/"+url.PathEscape(id), nil, nil); err != nil {
					return nil, err
				}
				return map[string]int{"closed": 1}, nil
			}
			ip := strings.TrimSpace(gets(in, "ip"))
			if ip == "" {
				return nil, fmt.Errorf("请指定连接 ID 或设备 IP")
			}
			var res struct {
				Connections []struct {
					ID       string `json:"id"`
					Metadata struct {
						SourceIP string `json:"sourceIP"`
					} `json:"metadata"`
				} `json:"connections"`
			}
			if err := d.clash().do("GET", "/connections", nil, &res); err != nil {
				return nil, err
			}
			n := 0
			for _, c := range res.Connections {
				if c.Metadata.SourceIP == ip {
					if d.clash().doCtx(d.baseCtx(), 2*time.Second, "DELETE", "/connections/"+url.PathEscape(c.ID), nil, nil) == nil {
						n++
					}
				}
			}
			return map[string]int{"closed": n}, nil
		},
		"POST /diagnose": func(r *http.Request, in map[string]json.RawMessage) (any, error) {
			return d.diagnose(gets(in, "host"), gets(in, "src_ip"))
		},
		"POST /node/unlock": func(r *http.Request, in map[string]json.RawMessage) (any, error) {
			name := strings.TrimSpace(gets(in, "node"))
			if _, ok := nodeMap(d.conf())[name]; !ok {
				return nil, fmt.Errorf("没有节点 %q", name)
			}
			return d.probeUnlock(name)
		},
		"POST /notify/save": func(r *http.Request, in map[string]json.RawMessage) (any, error) {
			u := strings.TrimSpace(gets(in, "url"))
			en := getb(in, "enabled")
			if u != "" && !(strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) {
				return nil, fmt.Errorf("推送地址必须以 http:// 或 https:// 开头")
			}
			if en && u == "" {
				return nil, fmt.Errorf("开启推送前请先填写 Webhook 地址")
			}
			return nil, d.applyEdit(applyOpts{metaOnly: true, desc: "告警推送设置已保存"}, func(m map[string]any) error {
				nm := map[string]any{
					"enabled":     en,
					"url":         u,
					"on_error":    getb(in, "on_error"),
					"on_sub_fail": getb(in, "on_sub_fail"),
					"on_new_dev":  getb(in, "on_new_dev"),
					"on_update":   getb(in, "on_update"),
				}
				m["notify"] = nm
				return nil
			})
		},
		"POST /notify/test": func(r *http.Request, in map[string]json.RawMessage) (any, error) {
			u := strings.TrimSpace(gets(in, "url"))
			if u == "" {
				u = d.conf().Notify.URL
			}
			if u == "" {
				return nil, fmt.Errorf("请先填写推送 Webhook 地址")
			}
			if !(strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) {
				return nil, fmt.Errorf("推送地址必须以 http:// 或 https:// 开头")
			}
			mgr := d.notify
			if mgr == nil {
				mgr = newNotifyMgr(d)
			}
			prov, err := mgr.send(u, "TinyLane 推送测试", fmt.Sprintf("测试消息发送成功（v%s · %s）", tlVersion, time.Now().In(cst).Format("15:04:05")))
			if err != nil {
				return nil, err
			}
			return map[string]any{"ok": true, "provider": prov}, nil
		},
	}
}

// ---------------- 域名路由诊断 ----------------

func cleanDiagHost(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		s = h
	}
	s = strings.Trim(s, "[]")
	s = strings.TrimSuffix(s, ".")
	return strings.ToLower(strings.TrimSpace(s))
}

func (d *Daemon) diagnose(rawHost, srcIP string) (map[string]any, error) {
	host := cleanDiagHost(rawHost)
	if host == "" || len(host) > 253 {
		return nil, fmt.Errorf("请输入有效的域名或 IP")
	}
	c := d.conf()
	var ips []string
	var dnsMS int64
	dnsErr := ""
	if addr, err := netip.ParseAddr(host); err == nil {
		ips = []string{addr.String()}
	} else if c.DNSPort > 0 {
		t0 := time.Now()
		ctx, cancel := context.WithTimeout(d.baseCtx(), 2500*time.Millisecond)
		res := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", fmt.Sprintf("127.0.0.1:%d", c.DNSPort))
			},
		}
		got, err := res.LookupIP(ctx, "ip4", host)
		cancel()
		dnsMS = time.Since(t0).Milliseconds()
		if err != nil {
			dnsErr = err.Error()
		} else {
			for _, ip := range got {
				if v4 := ip.To4(); v4 != nil {
					ips = append(ips, v4.String())
				}
			}
		}
	}

	cnHit := false
	if len(ips) > 0 {
		cnHit = anyInCIDRs(ips, loadCN4(c.RuleSets.Dir))
	}
	srcMAC := ""
	if srcIP != "" {
		srcMAC = strings.ToLower(arpMAC(srcIP))
		if srcMAC == "" {
			if l, ok := readLeases(d.leases)[srcIP]; ok {
				srcMAC = strings.ToLower(l[0])
			}
		}
	}
	ruleName, outbound := diagnoseRule(c, host, ips, srcIP, srcMAC, cnHit)

	// 查询当前 clash 实际运行模式与出口组的当前节点
	node := ""
	if outbound != "direct" && outbound != "block" {
		var proxies struct {
			Proxies map[string]clashProxy `json:"proxies"`
		}
		if d.clash().doCtx(d.baseCtx(), 2*time.Second, "GET", "/proxies", nil, &proxies) == nil {
			if px, ok := proxies.Proxies[outbound]; ok && px.Now != "" {
				node = px.Now
			}
		}
	}
	cnBypass := c.Mode == "rule" && (c.KernelCNBypass == nil || *c.KernelCNBypass) && cnHit && outbound == "direct"
	var customRS []string
	for _, r := range c.CustomRuleSets {
		if !r.Disabled && fileExists(customRSPath(c, r)) {
			customRS = append(customRS, r.Name)
		}
	}
	return map[string]any{
		"host":       host,
		"ips":        ips,
		"dns_ms":     dnsMS,
		"dns_err":    dnsErr,
		"cn_ip":      cnHit,
		"cn_bypass":  cnBypass,
		"rule":       ruleName,
		"outbound":   outbound,
		"node":       node,
		"custom_rs":  customRS,
		"block_quic": c.BlockQUIC,
	}, nil
}

func anyInCIDRs(ips, cidrs []string) bool {
	if len(ips) == 0 || len(cidrs) == 0 {
		return false
	}
	var addrs []netip.Addr
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
		}
	}
	for _, cs := range cidrs {
		p, err := parsePrefix(cs)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

// diagnoseRule：按 gen.go 路由顺序精确模拟规则匹配（自定义规则集由内核 .srs 匹配，单独在界面标注）。
func diagnoseRule(c *Config, host string, ips []string, srcIP, srcMAC string, cnHit bool) (string, string) {
	// 1. 私有 / 局域网 / 永久绕过
	if host == "localhost" || strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return "内置规则：局域网域名", "direct"
	}
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
			return "内置规则：私有 / 局域网 IP", "direct"
		}
	}
	if anyInCIDRs(ips, append(append([]string{}, c.AlwaysBypass.CIDR...), c.LAN.CIDR...)) {
		return "内置规则：局域网 / 永久绕过段", "direct"
	}
	// 2. 访客直连
	if srcIP != "" && c.Guest.DirectOnly {
		if anyInCIDRs([]string{srcIP}, c.Guest.IPs) || (srcMAC != "" && indexOf(lower(c.Guest.MACs), srcMAC) >= 0) {
			return "访客策略：仅直连", "direct"
		}
	}
	// 3. 按设备直连 + 全局直连模式
	var devEntry *Device
	if srcIP != "" {
		for i := range c.Devices {
			if c.Devices[i].IP == srcIP || (srcMAC != "" && strings.EqualFold(c.Devices[i].MAC, srcMAC)) {
				devEntry = &c.Devices[i]
				break
			}
		}
	}
	if devEntry != nil && devEntry.Mode == "direct" {
		return "设备策略（" + devEntry.Name + "）：全局直连", "direct"
	}
	if c.Mode == "direct" {
		return "全局运行模式：全局直连", "direct"
	}
	// 4. 固定规则（pin）
	for _, r := range c.Rules {
		if !r.Disabled && r.Pin && matchCustomRule(r, host, ips, srcIP) {
			return "固定规则：" + ruleDisp(r), r.Outbound
		}
	}
	// 5. 设备全局 + 全局代理模式
	if devEntry != nil && devEntry.Mode == "global" {
		g := devEntry.Group
		if g == "" {
			g = c.GlobalGroup
		}
		return "设备策略（" + devEntry.Name + "）：全局代理", g
	}
	if c.Mode == "global" {
		return "全局运行模式：全局代理", c.GlobalGroup
	}
	// 6. 自定义规则
	for _, r := range c.Rules {
		if !r.Disabled && !r.Pin && matchCustomRule(r, host, ips, srcIP) {
			return "自定义规则：" + ruleDisp(r), r.Outbound
		}
	}
	// 7. 国内域名 / 国内 IP
	if host == "cn" || strings.HasSuffix(host, ".cn") {
		return "内置规则：.cn 国内域名", "direct"
	}
	if cnHit {
		return "内置规则：geoip:cn（国内 IP 直连）", "direct"
	}
	// 8. 设备=国内直连·国外走指定组
	if devEntry != nil && devEntry.Mode == "intl" {
		g := devEntry.Group
		if g == "" {
			g = c.MainGroup
		}
		return "设备策略（" + devEntry.Name + "）：国外走指定组", g
	}
	return "默认出口（未命中直连/自定义规则）", c.MainGroup
}

func ruleDisp(r Rule) string {
	if r.Name != "" {
		return r.Name
	}
	return "未命名规则"
}

func matchCustomRule(r Rule, host string, ips []string, srcIP string) bool {
	if len(r.SourceIP) > 0 && (srcIP == "" || !anyInCIDRs([]string{srcIP}, r.SourceIP)) {
		return false
	}
	for _, d := range r.Domain {
		if strings.EqualFold(host, d) {
			return true
		}
	}
	for _, s := range r.DomainSuffix {
		s = strings.ToLower(strings.TrimPrefix(s, "."))
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	for _, k := range r.DomainKeyword {
		if k != "" && strings.Contains(host, strings.ToLower(k)) {
			return true
		}
	}
	for _, re := range r.DomainRegex {
		if rx, err := regexp.Compile(re); err == nil && rx.MatchString(host) {
			return true
		}
	}
	if len(r.IPCIDR) > 0 && anyInCIDRs(ips, r.IPCIDR) {
		return true
	}
	return false
}

// ---------------- 按需流媒体 / AI 解锁快检（11 项 · 4 并发池限流 · 零常驻内存） ----------------

type unlockItem struct {
	K      string `json:"k"`
	Group  string `json:"group"`  // ai | media
	Name   string `json:"name"`
	Status string `json:"status"` // ok | partial | no | err
	Detail string `json:"detail"`
}

var (
	reNFReg  = regexp.MustCompile(`(?i)netflix\.com/([a-z]{2})(?:-[a-z]{2})?/title/`)
	reLocReg = regexp.MustCompile(`(?i)/(?:[a-z]{2})-([a-z]{2})(?:/|$|\?)`)
	reYTGL   = regexp.MustCompile(`"(?:INNERTUBE_CONTEXT_GL|countryCode)"\s*:\s*"([A-Z]{2})"`)
	reTTReg  = regexp.MustCompile(`"region"\s*:\s*"([A-Z]{2})"`)
)

func parseNetflixRegion(origURL string) string {
	if m := reNFReg.FindStringSubmatch(origURL); m != nil {
		return strings.ToUpper(m[1])
	}
	if strings.Contains(strings.ToLower(origURL), "netflix.com/title/") {
		return "US"
	}
	return ""
}

func parseLocaleRegion(loc string) string {
	if m := reLocReg.FindStringSubmatch(loc); m != nil {
		return strings.ToUpper(m[1])
	}
	return ""
}

func withReg(base, reg string) string {
	if reg != "" {
		return base + " · " + reg
	}
	return base
}

func (d *Daemon) probeMuLock() *sync.Mutex {
	if d.wd != nil {
		return &d.wd.probeMu
	}
	return &egressLocalMu
}

func (d *Daemon) probeUnlock(name string) (map[string]any, error) {
	c := d.conf()
	if c.ProbeListen == "" {
		return nil, fmt.Errorf("未配置探测入口（probe_listen）")
	}
	mu := d.probeMuLock()
	mu.Lock()
	defer mu.Unlock()
	if err := d.clash().doCtx(d.baseCtx(), 5*time.Second, "PUT", "/proxies/"+url.PathEscape(probeTag), map[string]string{"name": name}, nil); err != nil {
		return nil, fmt.Errorf("切换探测节点失败：%v", err)
	}
	px, _ := url.Parse("http://" + c.ProbeListen)
	hc := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(px),
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	fetch := func(u string, limit int64) (int, string, http.Header, string, error) {
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		resp, err := hc.Do(req)
		if err != nil {
			return 0, "", nil, "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
		return resp.StatusCode, resp.Header.Get("Location"), resp.Header, string(b), nil
	}

	items := make([]unlockItem, 11)
	sem := make(chan struct{}, 4) // 固定 4 并发池，严格控低内存峰值
	var wg sync.WaitGroup
	run := func(idx int, fn func() unlockItem) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			items[idx] = fn()
		}()
	}

	// ---- AI 与搜索（4 项）----
	run(0, func() unlockItem {
		code, _, _, body, err := fetch("https://api.openai.com/v1/models", 8<<10)
		if err != nil {
			return unlockItem{"chatgpt", "ai", "ChatGPT / OpenAI", "err", "连接超时"}
		}
		lb := strings.ToLower(body)
		if code == 401 || code == 200 {
			return unlockItem{"chatgpt", "ai", "ChatGPT / OpenAI", "ok", "已解锁"}
		}
		if strings.Contains(lb, "unsupported_country") || strings.Contains(lb, "region_territory") {
			return unlockItem{"chatgpt", "ai", "ChatGPT / OpenAI", "no", "地区不支持"}
		}
		if code == 403 {
			return unlockItem{"chatgpt", "ai", "ChatGPT / OpenAI", "partial", "触发风控（403）"}
		}
		return unlockItem{"chatgpt", "ai", "ChatGPT / OpenAI", "partial", fmt.Sprintf("可能受限（HTTP %d）", code)}
	})
	run(1, func() unlockItem {
		code, loc, _, body, err := fetch("https://claude.ai/login", 16<<10)
		if err != nil {
			return unlockItem{"claude", "ai", "Claude", "err", "连接超时"}
		}
		ll := strings.ToLower(loc + " " + body)
		if strings.Contains(ll, "unavailable") {
			return unlockItem{"claude", "ai", "Claude", "no", "地区不支持"}
		}
		if code == 200 || code == 301 || code == 302 || code == 307 {
			return unlockItem{"claude", "ai", "Claude", "ok", "已解锁"}
		}
		if code == 403 {
			return unlockItem{"claude", "ai", "Claude", "partial", "触发人机验证"}
		}
		return unlockItem{"claude", "ai", "Claude", "no", fmt.Sprintf("不可用（HTTP %d）", code)}
	})
	run(2, func() unlockItem {
		code, loc, _, body, err := fetch("https://gemini.google.com/", 32<<10)
		if err != nil {
			return unlockItem{"gemini", "ai", "Google Gemini", "err", "连接超时"}
		}
		ll := strings.ToLower(loc)
		lb := strings.ToLower(body)
		if strings.Contains(ll, "/faq") || strings.Contains(ll, "supported-countries") ||
			strings.Contains(lb, "isn't currently supported") || strings.Contains(lb, "not available in your country") ||
			strings.Contains(lb, "region not supported") {
			return unlockItem{"gemini", "ai", "Google Gemini", "no", "地区不支持"}
		}
		if code == 200 || (code >= 300 && code < 400 && (strings.Contains(ll, "accounts.google") || strings.Contains(ll, "consent.google") || strings.Contains(ll, "gemini.google.com/app"))) {
			return unlockItem{"gemini", "ai", "Google Gemini", "ok", "已解锁"}
		}
		return unlockItem{"gemini", "ai", "Google Gemini", "no", fmt.Sprintf("受限（HTTP %d）", code)}
	})
	run(3, func() unlockItem {
		code, loc, _, body, err := fetch("https://www.google.com/search?q=tinylane&hl=en", 8<<10)
		if err != nil {
			return unlockItem{"google", "ai", "Google 搜索", "err", "连接超时"}
		}
		ll := strings.ToLower(loc)
		lb := strings.ToLower(body)
		if strings.Contains(ll, "google.cn") {
			return unlockItem{"google", "ai", "Google 搜索", "no", "疑似送中（跳转 CN）"}
		}
		if code == 429 || strings.Contains(ll, "/sorry/") || strings.Contains(lb, "google.com/sorry") {
			return unlockItem{"google", "ai", "Google 搜索", "partial", "触发人机验证"}
		}
		if code == 200 || (code >= 300 && code < 400 && strings.Contains(ll, "consent.google")) {
			return unlockItem{"google", "ai", "Google 搜索", "ok", "正常（无验证码）"}
		}
		return unlockItem{"google", "ai", "Google 搜索", "partial", fmt.Sprintf("异常（HTTP %d）", code)}
	})

	// ---- 流媒体与影音（7 项）----
	run(4, func() unlockItem {
		code, _, hdr, _, err := fetch("https://www.netflix.com/title/81280792", 8<<10)
		if err != nil {
			return unlockItem{"netflix", "media", "Netflix", "err", "连接超时"}
		}
		reg := parseNetflixRegion(hdr.Get("x-originating-url"))
		switch code {
		case 200, 301, 302:
			return unlockItem{"netflix", "media", "Netflix", "ok", withReg("全解锁（非自制剧）", reg)}
		case 404:
			return unlockItem{"netflix", "media", "Netflix", "partial", withReg("仅自制剧", reg)}
		case 403:
			return unlockItem{"netflix", "media", "Netflix", "no", "不可用（IP 受限）"}
		default:
			return unlockItem{"netflix", "media", "Netflix", "no", fmt.Sprintf("不可用（HTTP %d）", code)}
		}
	})
	run(5, func() unlockItem {
		code, loc, _, body, err := fetch("https://www.disneyplus.com/", 16<<10)
		if err != nil {
			return unlockItem{"disney", "media", "Disney+", "err", "连接超时"}
		}
		ll := strings.ToLower(loc + " " + body)
		if strings.Contains(ll, "unavailable") {
			return unlockItem{"disney", "media", "Disney+", "no", "地区不支持"}
		}
		if code == 200 || code == 301 || code == 302 || code == 307 {
			return unlockItem{"disney", "media", "Disney+", "ok", withReg("已解锁", parseLocaleRegion(loc))}
		}
		return unlockItem{"disney", "media", "Disney+", "no", fmt.Sprintf("受限（HTTP %d）", code)}
	})
	run(6, func() unlockItem {
		code, loc, _, body, err := fetch("https://www.youtube.com/premium", 96<<10)
		if err != nil {
			return unlockItem{"youtube", "media", "YouTube Premium", "err", "连接超时"}
		}
		if strings.Contains(strings.ToLower(body), "not available in your country") {
			return unlockItem{"youtube", "media", "YouTube Premium", "no", "地区不支持"}
		}
		if m := reYTGL.FindStringSubmatch(body); m != nil {
			reg := m[1]
			if reg == "CN" {
				return unlockItem{"youtube", "media", "YouTube Premium", "no", "疑似送中（CN）"}
			}
			return unlockItem{"youtube", "media", "YouTube Premium", "ok", "已解锁 · " + reg}
		}
		if code == 200 || (code >= 300 && code < 400 && strings.Contains(strings.ToLower(loc), "consent.youtube")) {
			return unlockItem{"youtube", "media", "YouTube Premium", "ok", "已解锁"}
		}
		return unlockItem{"youtube", "media", "YouTube Premium", "no", fmt.Sprintf("不可用（HTTP %d）", code)}
	})
	run(7, func() unlockItem {
		code, _, _, body, err := fetch("https://www.tiktok.com/explore", 160<<10)
		if err != nil {
			return unlockItem{"tiktok", "media", "TikTok", "err", "连接超时"}
		}
		if m := reTTReg.FindStringSubmatch(body); m != nil {
			reg := m[1]
			if reg == "CN" || reg == "HK" {
				return unlockItem{"tiktok", "media", "TikTok", "no", "地区不支持（" + reg + "）"}
			}
			return unlockItem{"tiktok", "media", "TikTok", "ok", "已解锁 · " + reg}
		}
		if code == 403 || code == 451 {
			return unlockItem{"tiktok", "media", "TikTok", "no", "地区不支持"}
		}
		return unlockItem{"tiktok", "media", "TikTok", "partial", "未识别到地区"}
	})
	run(8, func() unlockItem {
		code, _, _, body, err := fetch("https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&country=XX", 4<<10)
		if err != nil {
			return unlockItem{"spotify", "media", "Spotify", "err", "连接超时"}
		}
		var sp struct {
			Status  int    `json:"status"`
			Country string `json:"country"`
		}
		if json.Unmarshal([]byte(body), &sp) == nil && sp.Country != "" && sp.Status != 320 {
			return unlockItem{"spotify", "media", "Spotify", "ok", "已解锁 · " + strings.ToUpper(sp.Country)}
		}
		if sp.Status == 320 || code == 403 {
			return unlockItem{"spotify", "media", "Spotify", "no", "地区不支持"}
		}
		return unlockItem{"spotify", "media", "Spotify", "no", fmt.Sprintf("不可用（HTTP %d）", code)}
	})
	run(9, func() unlockItem {
		code, _, _, body, err := fetch("https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&type=&otype=json&ep_id=183799&fourk=1&fnver=0&fnval=16&module=bangumi", 4<<10)
		if err != nil {
			return unlockItem{"bilibili", "media", "Bilibili 港澳台", "err", "连接超时"}
		}
		var bl struct {
			Code int `json:"code"`
		}
		if json.Unmarshal([]byte(body), &bl) == nil {
			if bl.Code == 0 {
				return unlockItem{"bilibili", "media", "Bilibili 港澳台", "ok", "已解锁（港澳台）"}
			}
			if bl.Code == -10403 {
				return unlockItem{"bilibili", "media", "Bilibili 港澳台", "no", "地区不支持"}
			}
		}
		return unlockItem{"bilibili", "media", "Bilibili 港澳台", "no", fmt.Sprintf("不可用（HTTP %d）", code)}
	})
	run(10, func() unlockItem {
		code, _, _, body, err := fetch("https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=14667", 4<<10)
		if err != nil {
			return unlockItem{"bahamut", "media", "动画疯 Bahamut", "err", "连接超时"}
		}
		var bh struct {
			AnimeSn int `json:"animeSn"`
		}
		if code == 200 && json.Unmarshal([]byte(body), &bh) == nil && bh.AnimeSn > 0 {
			return unlockItem{"bahamut", "media", "动画疯 Bahamut", "ok", "已解锁（台湾）"}
		}
		return unlockItem{"bahamut", "media", "动画疯 Bahamut", "no", "仅限台湾"}
	})
	wg.Wait()
	out := map[string]any{"node": name, "items": items}
	if d.egress != nil {
		if eg, ok, _ := d.egress.get(name); ok {
			out["egress"] = eg
		}
	}
	return out, nil
}

// ---------------- 极简 Webhook 告警推送 ----------------

type NotifyMgr struct {
	d      *Daemon
	mu     sync.Mutex
	recent map[string]time.Time // 30s 去重
	sent   []time.Time          // 1 小时限流（最多 12 条）
}

func newNotifyMgr(d *Daemon) *NotifyMgr {
	return &NotifyMgr{d: d, recent: map[string]time.Time{}}
}

func notifyView(n NotifyConf) map[string]any {
	return map[string]any{
		"enabled":     n.Enabled,
		"url":         n.URL,
		"on_error":    n.onError(),
		"on_sub_fail": n.onSubFail(),
		"on_new_dev":  n.OnNewDev,
		"on_update":   n.onUpdate(),
	}
}

func (nm *NotifyMgr) onEvent(kind, msg string) {
	if nm == nil || nm.d == nil {
		return
	}
	c := nm.d.conf()
	if c == nil || !c.Notify.Enabled || c.Notify.URL == "" {
		return
	}
	title := ""
	switch {
	case kind == "error" && c.Notify.onError():
		title = "TinyLane 异常告警"
	case kind == "sub" && c.Notify.onSubFail() && (strings.Contains(msg, "失败") || strings.Contains(msg, "未应用")):
		title = "TinyLane 订阅告警"
	case c.Notify.OnNewDev && strings.Contains(msg, "新设备"):
		title = "TinyLane 新设备入网"
	case kind == "system" && c.Notify.onUpdate() && strings.Contains(msg, "发现新测试版"):
		title = "TinyLane 发现新测试版"
	case kind == "system" && c.Notify.onUpdate() && strings.Contains(msg, "发现新版本"):
		title = "TinyLane 发现新版本"
	default:
		return
	}
	if !nm.allow(title + "|" + msg) {
		return
	}
	u := c.Notify.URL
	go nm.send(u, title, msg)
}

func (nm *NotifyMgr) allow(key string) bool {
	nm.mu.Lock()
	defer nm.mu.Unlock()
	now := time.Now()
	if t, ok := nm.recent[key]; ok && now.Sub(t) < 30*time.Second {
		return false
	}
	// 清理过期去重键，防止 map 增长
	for k, t := range nm.recent {
		if now.Sub(t) > 2*time.Minute {
			delete(nm.recent, k)
		}
	}
	keep := nm.sent[:0]
	for _, t := range nm.sent {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
		}
	}
	nm.sent = keep
	if len(nm.sent) >= 12 {
		return false
	}
	nm.recent[key] = now
	nm.sent = append(nm.sent, now)
	return true
}

func notifyPayload(rawURL, title, body string) (string, []byte, map[string]string, string) {
	lu := strings.ToLower(rawURL)
	full := title + "\n" + body
	switch {
	case strings.Contains(lu, "open.feishu.cn") || strings.Contains(lu, "open.larksuite.com"):
		b, _ := json.Marshal(map[string]any{"msg_type": "text", "content": map[string]string{"text": full}})
		return "application/json", b, nil, "飞书"
	case strings.Contains(lu, "qyapi.weixin.qq.com"):
		b, _ := json.Marshal(map[string]any{"msg_type": "text", "text": map[string]string{"content": full}})
		return "application/json", b, nil, "企业微信"
	case strings.Contains(lu, "oapi.dingtalk.com"):
		b, _ := json.Marshal(map[string]any{"msgtype": "text", "text": map[string]string{"content": full}})
		return "application/json", b, nil, "钉钉"
	case strings.Contains(lu, "api.telegram.org"):
		b, _ := json.Marshal(map[string]any{"text": full})
		return "application/json", b, nil, "Telegram"
	case strings.Contains(lu, "api.day.app") || strings.Contains(lu, "bark"):
		b, _ := json.Marshal(map[string]any{"title": title, "body": body, "group": "TinyLane"})
		return "application/json", b, nil, "Bark"
	case strings.Contains(lu, "ntfy.sh") || strings.Contains(lu, "/ntfy"):
		return "text/plain; charset=utf-8", []byte(body), map[string]string{"Title": title}, "ntfy"
	default:
		b, _ := json.Marshal(map[string]any{"title": title, "body": body, "text": full, "source": "tinylane"})
		return "application/json", b, nil, "Webhook"
	}
}

func (nm *NotifyMgr) send(rawURL, title, body string) (string, error) {
	ct, payload, hdrs, prov := notifyPayload(rawURL, title, body)
	try := func(hc *http.Client) error {
		req, err := http.NewRequest("POST", rawURL, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", ct)
		req.Header.Set("User-Agent", "tinylane/"+tlVersion)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil
	}
	var dns, px string
	if nm != nil && nm.d != nil && nm.d.conf() != nil {
		c := nm.d.conf()
		if len(c.DNS.CN) > 0 {
			dns = c.DNS.CN[0]
		}
		px = c.MixedListen
	}
	var directHC *http.Client
	if dns != "" {
		directHC = httpClientDirect(dns)
		directHC.Timeout = 10 * time.Second
	} else {
		directHC = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	}
	err := try(directHC)
	if err == nil {
		return prov, nil
	}
	if px != "" {
		if pu, perr := url.Parse("http://" + px); perr == nil {
			hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
			if err2 := try(hc); err2 == nil {
				return prov, nil
			}
		}
	}
	return prov, err
}
