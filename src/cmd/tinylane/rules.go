package main

// update-rules：下载 geosite-cn / geoip-cn .srs 到闪存（体积几百 KB）。
// 直连下载（路由器本机流量不经过 tproxy），DNS 直接问国内 DNS，不依赖 dnsmasq / sing-box 是否在跑。

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func httpClientDirect(dnsServer string) *http.Client {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 4 * time.Second}
			return d.DialContext(ctx, "udp", net.JoinHostPort(dnsServer, "53"))
		},
	}
	dialer := &net.Dialer{Timeout: 6 * time.Second, Resolver: resolver}
	tr := &http.Transport{
		DialContext:           func(ctx context.Context, n, a string) (net.Conn, error) { return dialer.DialContext(ctx, "tcp4", a) },
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		Proxy:                 nil,
		DisableKeepAlives:     true,
		DisableCompression:    true,
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}
}

func httpClientProxy(mixedListen string) (*http.Client, error) {
	px, err := url.Parse("http://" + mixedListen)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
		Proxy:                 http.ProxyURL(px),
		DisableKeepAlives:     true,
		DisableCompression:    true,
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}, nil
}

// preferProxyHost：国内直连普遍受阻的 GitHub 源在代理可用时优先走代理，避免直连白等 6–10 秒超时。
func preferProxyHost(rawURL string) bool {
	pu, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	h := strings.ToLower(pu.Hostname())
	return h == "raw.githubusercontent.com" || h == "github.com" || h == "objects.githubusercontent.com" || h == "gist.githubusercontent.com"
}

// srs 文件头：魔数 "SRS"
func validSRS(b []byte) bool { return len(b) > 16 && bytes.HasPrefix(b, []byte("SRS")) }

// fetchProgress：流式下载并节流回报进度（每 ~50ms），显式请求 identity 保留真实 Content-Length。
func fetchProgress(ctx context.Context, cl *http.Client, u, ua string, maxBytes int64, onProg func(got, total, speed int64)) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	total := resp.ContentLength
	if total < 0 {
		total = 0
	}
	if maxBytes > 0 && total > maxBytes {
		return nil, fmt.Errorf("文件体积 %.1f MB 超过上限 %.0f MB", float64(total)/(1<<20), float64(maxBytes)/(1<<20))
	}
	if onProg != nil {
		onProg(0, total, 0)
	}
	var buf bytes.Buffer
	if total > 0 && total <= maxBytes {
		buf.Grow(int(total))
	}
	chunk := make([]byte, 4<<10)
	start := time.Now()
	lastEmit := start
	var got int64
	for {
		n, rerr := resp.Body.Read(chunk)
		if n > 0 {
			got += int64(n)
			if maxBytes > 0 && got > maxBytes {
				return nil, fmt.Errorf("文件超过上限 %.0f MB", float64(maxBytes)/(1<<20))
			}
			buf.Write(chunk[:n])
			if onProg != nil && time.Since(lastEmit) >= 50*time.Millisecond {
				el := time.Since(start).Seconds()
				var spd int64
				if el > 0.01 {
					spd = int64(float64(got) / el)
				}
				onProg(got, total, spd)
				lastEmit = time.Now()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	if onProg != nil {
		el := time.Since(start).Seconds()
		var spd int64
		if el > 0.01 {
			spd = int64(float64(got) / el)
		}
		if total == 0 {
			total = got
		}
		onProg(got, total, spd)
	}
	return buf.Bytes(), nil
}

// fetchURLProgress：按域名智能选择路径（GitHub 源优先代理失败退直连；CDN 镜像优先直连失败退代理）并实时透传进度。
func fetchURLProgress(ctx context.Context, c *Config, u, ua string, maxBytes int64, onProg func(via string, got, total, speed int64)) ([]byte, error) {
	dnsIP := "223.5.5.5"
	if c != nil && len(c.DNS.CN) > 0 && net.ParseIP(c.DNS.CN[0]) != nil {
		dnsIP = c.DNS.CN[0]
	}
	wrap := func(via string) func(got, total, speed int64) {
		if onProg == nil {
			return nil
		}
		return func(got, total, speed int64) { onProg(via, got, total, speed) }
	}
	hasProxy := c != nil && c.Enabled && c.MixedListen != ""
	var order []string
	if hasProxy && preferProxyHost(u) {
		order = []string{"proxy", "direct"}
	} else if hasProxy {
		order = []string{"direct", "proxy"}
	} else {
		order = []string{"direct"}
	}
	var lastErr error
	for _, via := range order {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		var cl *http.Client
		if via == "proxy" {
			var perr error
			cl, perr = httpClientProxy(c.MixedListen)
			if perr != nil {
				lastErr = perr
				continue
			}
		} else {
			cl = httpClientDirect(dnsIP)
		}
		if onProg != nil {
			onProg(via, 0, 0, 0)
		}
		data, err := fetchProgress(ctx, cl, u, ua, maxBytes, wrap(via))
		if err == nil {
			return data, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func updateOneBuiltinRule(ctx context.Context, c *Config, file string, onTry func(idx, tot int, u string), onProg func(via string, got, total, speed int64), onVerify func()) (rsStat, string, error) {
	urls := builtinRSURLs(c, file)
	if len(urls) == 0 {
		return rsStat{}, "", fmt.Errorf("%s 没有可用下载链接", file)
	}
	dst := filepath.Join(c.RuleSets.Dir, file)
	var errs []string
	for i, raw := range urls {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		if onTry != nil {
			onTry(i+1, len(urls), u)
		}
		data, err := fetchURLProgress(ctx, c, u, "tinylane/"+tlVersion, 16<<20, onProg)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s：%v", u, err))
			continue
		}
		if onVerify != nil {
			onVerify()
		}
		st, err := parseRuleSet("binary", data)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s：%v", u, err))
			continue
		}
		if err := writeFileAtomic(dst, data, 0o644); err != nil {
			return rsStat{}, "", err
		}
		return st, u, nil
	}
	if len(errs) == 0 {
		return rsStat{}, "", fmt.Errorf("%s 下载失败", file)
	}
	return rsStat{}, "", fmt.Errorf("所有链接均失败（最后：%s）", errs[len(errs)-1])
}

func updateRules(c *Config, force bool) error {
	files := []string{"geosite-cn.srs", "geoip-cn.srs"}
	var firstErr error
	for _, file := range files {
		dst := filepath.Join(c.RuleSets.Dir, file)
		if !force {
			if c.RuleSets.UpdateDays < 0 {
				continue
			}
			days := c.RuleSets.UpdateDays
			if days == 0 {
				days = 7
			}
			if st, err := os.Stat(dst); err == nil && time.Since(st.ModTime()) < time.Duration(days)*24*time.Hour {
				fmt.Printf("%s 未过期（%s），跳过\n", file, st.ModTime().Format("2006-01-02"))
				continue
			}
		}
		st, used, err := updateOneBuiltinRule(context.Background(), c, file, nil, nil, nil)
		if err != nil {
			if _, serr := os.Stat(dst); serr == nil {
				fmt.Fprintf(os.Stderr, "%s 下载全部失败，继续用旧文件：%v\n", file, err)
			} else if firstErr == nil {
				firstErr = fmt.Errorf("%s 下载失败且本地没有旧文件：%v", file, err)
			}
			continue
		}
		fmt.Printf("%s ← %s（%d 条）\n", file, used, st.count)
	}
	return firstErr
}

func fetch(cl *http.Client, u string) ([]byte, error) {
	return fetchProgress(context.Background(), cl, u, "tinylane/"+tlVersion, 16<<20, nil)
}
