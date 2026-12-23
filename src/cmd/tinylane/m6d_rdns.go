package main

// M6d：内核进程（tinylane run）里的 DNS 反查表 + unix socket 查询口。
// 只读旁路：钩子在 sing-box 记录 DNS 应答时被调用，不改变解析结果和路由。

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
	sbdns "github.com/sagernet/sing-box/dns"
)

const (
	rdnsSock     = "rdns.sock"
	rdnsMax      = 4096
	rdnsGrace    = 120 // 秒：TTL 到了之后再留一会儿（设备自己也会缓存）
	rdnsMinTT    = 60
	dnsBlockCap  = 200 // 最多保留最近 200 个被 DNS 拦截的去重域名（约 12 KB 内存）
)

type dnsBlockEnt struct {
	Domain string `json:"d"`
	Last   int64  `json:"t"`
	Count  int    `json:"n"`
}

type dnsBlockSnap struct {
	Total  int64         `json:"total"`
	Unique int           `json:"unique"`
	Items  []dnsBlockEnt `json:"items"`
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

	// DNS 广告拦截统计（按北京时间自然日清零，固定上限 200 域名，~12 KB 内存）
	bDay   string
	bTotal int64
	bList  []dnsBlockEnt
}

func newRdnsTable(n int) *rdnsTable {
	return &rdnsTable{m: make(map[uint32]rdnsEnt, 256), cap: n, now: func() int64 { return time.Now().Unix() }}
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
		t.bList = t.bList[:0]
	}
}

func (t *rdnsTable) onDNSBlock(dom string) {
	dom = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
	if dom == "" || len(dom) > 253 {
		return
	}
	ts := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resetDayLocked(ts)
	t.bTotal++
	for i := range t.bList {
		if t.bList[i].Domain == dom {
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
	t.bList[0] = dnsBlockEnt{Domain: dom, Last: ts, Count: 1}
}

func (t *rdnsTable) blockSnap() dnsBlockSnap {
	ts := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.resetDayLocked(ts)
	cp := make([]dnsBlockEnt, len(t.bList))
	copy(cp, t.bList)
	return dnsBlockSnap{Total: t.bTotal, Unique: len(cp), Items: cp}
}

func (t *rdnsTable) clearBlocks() {
	ts := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bDay = time.Unix(ts, 0).In(cst).Format("2006-01-02")
	t.bTotal = 0
	t.bList = t.bList[:0]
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
