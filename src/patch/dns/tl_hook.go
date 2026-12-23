package dns

// TinyLane M6d：DNS 应答旁路钩子（只读，不改变解析/路由行为）。
// build.sh 在 recordReverseMapping 开头插入一行调用；钩子为 nil 时零开销。

import mDNS "github.com/miekg/dns"

var (
	tlDNSHook      func(*mDNS.Msg)
	tlDNSBlockHook func(string)
)

// SetTinyLaneDNSHook 由 tinylane run 在启动前设置。
func SetTinyLaneDNSHook(f func(*mDNS.Msg)) { tlDNSHook = f }

// SetTinyLaneDNSBlockHook 记录本地 DNS 规则（如去广告 NXDOMAIN/REFUSED）拦下的域名。
func SetTinyLaneDNSBlockHook(f func(string)) { tlDNSBlockHook = f }

func tlCallDNSHook(response *mDNS.Msg, local bool) {
	if response == nil {
		return
	}
	if len(response.Answer) > 0 {
		if h := tlDNSHook; h != nil {
			h(response)
		}
		return
	}
	if local && (response.Rcode == mDNS.RcodeNameError || response.Rcode == mDNS.RcodeRefused) && len(response.Question) > 0 {
		if h := tlDNSBlockHook; h != nil {
			h(response.Question[0].Name)
		}
	}
}
