package main

// M6d：内核进程（tinylane run）里的 DNS 反查表 + unix socket 查询口。
// 只读旁路：钩子在 sing-box 记录 DNS 应答时被调用，不改变解析结果和路由。

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	C "github.com/sagernet/sing-box/constant"
	sbdns "github.com/sagernet/sing-box/dns"
)

const (
	rdnsSock     = "rdns.sock"
	rdnsMax      = 4096
	rdnsGrace    = 120 // 秒：TTL 到了之后再留一会儿（设备自己也会缓存）
	rdnsMinTT    = 60
	dnsBlockCap  = 240 // 最多保留最近 240 条按「域名+设备」去重的 DNS 拦截记录（约 16 KB 内存）
)

type dnsBlockEnt struct {
	Domain string `json:"d"`
	Src    string `json:"s,omitempty"` // 来源设备 LAN IP（来自 dnsmasq addsubnet=32）
	Last   int64  `json:"t"`
	Count  int    `json:"n"`
}

type dnsBlockSnap struct {
	Total  int64            `json:"total"`
	Unique int              `json:"unique"`
	ByIP   map[string]int64 `json:"by_ip,omitempty"`
	Items  []dnsBlockEnt    `json:"items"`
}

type rdnsEnt struct {
	name string
	exp  int64
}

type rdnsTable struct {
	mu   sync.Mutex
	m    map[uint32]rdnsEnt
	ring []uint32
	pos  int
	cap  int
	now  func() int64

	// DNS 广告拦截统计（按北京时间自然日清零，按「域名+设备」去重上限 240 条，~16 KB 内存）
	bDay   string
	bTotal int64
	bByIP  map[string]int64
	bList  []dnsBlockEnt

	// 按代理节点统计的实时累计流量（跨 SIGHUP 重载保持单调，供订阅实时累加与校准）
	outMu     sync.Mutex
	outClosed map[string][2]int64
	outHigh   map[string][2]int64
	outTM     *trafficcontrol.Manager
}

func newRdnsTable(n int) *rdnsTable {
	return &rdnsTable{
		m:         make(map[uint32]rdnsEnt, 256),
		cap:       n,
		now:       func() int64 { return time.Now().Unix() },
		bByIP:     map[string]int64{},
		outClosed: map[string][2]int64{},
		outHigh:   map[string][2]int64{},
	}
}

func (t *rdnsTable) add(ip uint32, name string, ttl uint32) {
	if ttl < rdnsMinTT {
		ttl = rdnsMinTT
	}
	if ttl > 86400 {
		ttl = 86400
	}
	exp := t.now() + int64(ttl) + rdnsGrace
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[ip]; ok {
		if e.name != name {
			e.name = name
		}
		e.exp = exp
		t.m[ip] = e
		return
	}
	if len(t.ring) < t.cap {
		t.ring = append(t.ring, ip)
	} else { // 满了：淘汰最早加入的
		delete(t.m, t.ring[t.pos])
		t.ring[t.pos] = ip
		t.pos = (t.pos + 1) % t.cap
	}
	t.m[ip] = rdnsEnt{name, exp}
}

func (t *rdnsTable) get(ip uint32) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[ip]
	if !ok || e.exp < t.now() {
		return "", false
	}
	return e.name, true
}

func (t *rdnsTable) len() int { t.mu.Lock(); defer t.mu.Unlock(); return len(t.m) }

// onDNS：记 A 记录 → 问题域名（CNAME 链统一记成用户查询的名字，如 www.baidu.com 而不是 shifen）。
func (t *rdnsTable) onDNS(msg *mDNS.Msg) {
	q := ""
	if len(msg.Question) > 0 {
		q = strings.ToLower(strings.TrimSuffix(msg.Question[0].Name, "."))
	}
	for _, rr := range msg.Answer {
		a, ok := rr.(*mDNS.A)
		if !ok {
			continue
		}
		v4 := a.A.To4()
		if v4 == nil {
			continue
		}
		name := q
		if name == "" {
			name = strings.ToLower(strings.TrimSuffix(a.Hdr.Name, "."))
		}
		if name == "" || len(name) > 253 {
			continue
		}
		t.add(uint32(v4[0])<<24|uint32(v4[1])<<16|uint32(v4[2])<<8|uint32(v4[3]), name, a.Hdr.Ttl)
	}
}

func (t *rdnsTable) resetDayLocked(ts int64) {
	day := time.Unix(ts, 0).In(cst).Format("2006-01-02")
	if t.bDay != day {
		t.bDay = day
		t.bTotal = 0
		t.bByIP = map[string]int64{}
		t.bList = t.bList[:0]
	}
}

func (t *rdnsTable) onDNSBlock(dom, src string) {
	dom = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
	if dom == "" || len(dom) > 253 {
		return
	}
	src = strings.TrimSpace(src)
	if len(src) > 45 {
		src = ""
	}
	ts := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resetDayLocked(ts)
	t.bTotal++
	if src != "" {
		if t.bByIP == nil {
			t.bByIP = map[string]int64{}
		}
		if len(t.bByIP) < 256 || t.bByIP[src] > 0 {
			t.bByIP[src]++
		}
	}
	for i := range t.bList {
		if t.bList[i].Domain == dom && t.bList[i].Src == src {
			e := t.bList[i]
			e.Last = ts
			e.Count++
			copy(t.bList[1:i+1], t.bList[:i])
			t.bList[0] = e
			return
		}
	}
	if len(t.bList) < dnsBlockCap {
		t.bList = append(t.bList, dnsBlockEnt{})
	}
	copy(t.bList[1:], t.bList[:len(t.bList)-1])
	t.bList[0] = dnsBlockEnt{Domain: dom, Src: src, Last: ts, Count: 1}
}

func (t *rdnsTable) blockSnap() dnsBlockSnap {
	ts := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resetDayLocked(ts)
	cp := make([]dnsBlockEnt, len(t.bList))
	copy(cp, t.bList)
	doms := make(map[string]struct{}, len(cp))
	for _, e := range cp {
		doms[e.Domain] = struct{}{}
	}
	var by map[string]int64
	if len(t.bByIP) > 0 {
		by = make(map[string]int64, len(t.bByIP))
		for k, v := range t.bByIP {
			by[k] = v
		}
	}
	return dnsBlockSnap{Total: t.bTotal, Unique: len(doms), ByIP: by, Items: cp}
}

func (t *rdnsTable) clearBlocks() {
	ts := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bDay = time.Unix(ts, 0).In(cst).Format("2006-01-02")
	t.bTotal = 0
	t.bByIP = map[string]int64{}
	t.bList = t.bList[:0]
}

func trackableOutbound(out, typ string) bool {
	return typ != C.TypeDNS && out != "" && out != "direct" && out != "block" && out != probeTag
}

func (t *rdnsTable) addClosedOut(tag string, up, dn int64) {
	if tag == "" || (up <= 0 && dn <= 0) {
		return
	}
	t.outMu.Lock()
	cur := t.outClosed[tag]
	t.outClosed[tag] = [2]int64{cur[0] + up, cur[1] + dn}
	t.outMu.Unlock()
}

// attachTraffic：挂载 sing-box 内置 trafficcontrol.Manager，监听连接关闭事件并叠加活跃连接实时字节；
// 零额外连接包装器、零内核补丁，SIGHUP 重载前调用返回的 detach 把活跃字节无损折算进 outClosed。
func (t *rdnsTable) attachTraffic(ctx context.Context, tm *trafficcontrol.Manager) func() {
	if t == nil || tm == nil {
		return func() {}
	}
	t.outMu.Lock()
	t.outTM = tm
	t.outMu.Unlock()
	sub, done, err := tm.SubscribeEvents()
	stopped := make(chan struct{})
	consume := func(ev trafficcontrol.ConnectionEvent) {
		if ev.Type != trafficcontrol.ConnectionEventClosed || ev.Metadata == nil {
			return
		}
		md := ev.Metadata
		if !trackableOutbound(md.Outbound, md.OutboundType) {
			return
		}
		var up, dn int64
		if md.Upload != nil {
			up = md.Upload.Load()
		}
		if md.Download != nil {
			dn = md.Download.Load()
		}
		t.addClosedOut(md.Outbound, up, dn)
	}
	if err == nil {
		go func() {
			defer close(stopped)
			for {
				select {
				case <-done:
					return
				case <-ctx.Done():
					return
				case ev := <-sub:
					consume(ev)
				}
			}
		}()
	} else {
		close(stopped)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if err == nil {
				tm.UnSubscribeEvents(sub)
				<-stopped
			drain:
				for {
					select {
					case ev := <-sub:
						consume(ev)
					default:
						break drain
					}
				}
			}
			t.outMu.Lock()
			for _, md := range tm.Connections() {
				if md == nil || !trackableOutbound(md.Outbound, md.OutboundType) {
					continue
				}
				var up, dn int64
				if md.Upload != nil {
					up = md.Upload.Load()
				}
				if md.Download != nil {
					dn = md.Download.Load()
				}
				if up > 0 || dn > 0 {
					cur := t.outClosed[md.Outbound]
					t.outClosed[md.Outbound] = [2]int64{cur[0] + up, cur[1] + dn}
				}
			}
			for tag, h := range t.outHigh {
				cur := t.outClosed[tag]
				t.outClosed[tag] = [2]int64{max64(cur[0], h[0]), max64(cur[1], h[1])}
			}
			if t.outTM == tm {
				t.outTM = nil
			}
			t.outMu.Unlock()
		})
	}
}

func (t *rdnsTable) outTrafficSnap() map[string][2]int64 {
	t.outMu.Lock()
	defer t.outMu.Unlock()
	out := make(map[string][2]int64, len(t.outClosed)+len(t.outHigh))
	for tag, v := range t.outClosed {
		out[tag] = v
	}
	if t.outTM != nil {
		for _, md := range t.outTM.Connections() {
			if md == nil || !trackableOutbound(md.Outbound, md.OutboundType) {
				continue
			}
			var up, dn int64
			if md.Upload != nil {
				up = md.Upload.Load()
			}
			if md.Download != nil {
				dn = md.Download.Load()
			}
			if up > 0 || dn > 0 {
				cur := out[md.Outbound]
				out[md.Outbound] = [2]int64{cur[0] + up, cur[1] + dn}
			}
		}
	}
	for tag, v := range out {
		if h, ok := t.outHigh[tag]; ok {
			if v[0] < h[0] {
				v[0] = h[0]
			}
			if v[1] < h[1] {
				v[1] = h[1]
			}
		}
		t.outHigh[tag] = v
		out[tag] = v
	}
	for tag, h := range t.outHigh {
		if _, ok := out[tag]; !ok {
			out[tag] = h
		}
	}
	return out
}

func (t *rdnsTable) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			sc := bufio.NewScanner(c)
			w := bufio.NewWriter(c)
			n := 0
			for sc.Scan() && n < 512 {
				ln := sc.Text()
				if ln == "" {
					break
				}
				if ln == "!BLOCKS" {
					b, _ := json.Marshal(t.blockSnap())
					w.Write(b)
					w.WriteByte('\n')
					w.Flush()
					return
				}
				if ln == "!BLOCKS_CLEAR" {
					t.clearBlocks()
					w.WriteString("OK\n")
					w.Flush()
					return
				}
				if ln == "!OUT_TRAFFIC" {
					b, _ := json.Marshal(t.outTrafficSnap())
					w.Write(b)
					w.WriteByte('\n')
					w.Flush()
					return
				}
				n++
				if ip, ok := ip4([]byte(ln)); ok {
					if name, ok := t.get(ip); ok {
						w.WriteString(ln)
						w.WriteByte(' ')
						w.WriteString(name)
						w.WriteByte('\n')
					}
				}
			}
			w.WriteByte('\n')
			w.Flush()
		}(c)
	}
}

func rdnsBlocks(sock string) dnsBlockSnap {
	snap := dnsBlockSnap{Items: []dnsBlockEnt{}}
	c, err := net.DialTimeout("unix", sock, 600*time.Millisecond)
	if err != nil {
		return snap
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	c.Write([]byte("!BLOCKS\n"))
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 4096), 256*1024)
	if sc.Scan() {
		json.Unmarshal(sc.Bytes(), &snap)
	}
	if snap.Items == nil {
		snap.Items = []dnsBlockEnt{}
	}
	return snap
}

func rdnsBlocksClear(sock string) {
	c, err := net.DialTimeout("unix", sock, 600*time.Millisecond)
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	c.Write([]byte("!BLOCKS_CLEAR\n"))
}

// rdnsOutTraffic：读取内核按节点名累计的实时 [up, down] 字节。通信失败返回 nil（区分于合法空表）。
func rdnsOutTraffic(sock string) map[string][2]int64 {
	c, err := net.DialTimeout("unix", sock, 600*time.Millisecond)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := c.Write([]byte("!OUT_TRAFFIC\n")); err != nil {
		return nil
	}
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 4096), 256*1024)
	if !sc.Scan() {
		return nil
	}
	out := map[string][2]int64{}
	if err := json.Unmarshal(sc.Bytes(), &out); err != nil {
		return nil
	}
	return out
}

// startRdns：在当前工作目录建 rdns.sock（0600）。失败只是没有域名，不影响内核。
func startRdns() *rdnsTable {
	t := newRdnsTable(rdnsMax)
	os.Remove(rdnsSock)
	l, err := net.Listen("unix", rdnsSock)
	if err != nil {
		return t
	}
	os.Chmod(rdnsSock, 0o600)
	sbdns.SetTinyLaneDNSHook(t.onDNS)
	sbdns.SetTinyLaneDNSBlockHook(t.onDNSBlock)
	go t.serve(l)
	return t
}
