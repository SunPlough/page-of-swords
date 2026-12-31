package respond

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNftScript(t *testing.T) {
	now := time.Now()
	got := nftScript([]rule{
		{ip: netip.MustParseAddr("203.0.113.9"), until: now.Add(time.Hour)},
		{ip: netip.MustParseAddr("2001:db8::9"), until: now.Add(time.Hour)},
		{ip: netip.MustParseAddr("203.0.113.10"), until: now.Add(-time.Hour)},
		{port: 6379}, {port: 3306},
	}, now)
	for _, want := range []string{
		"203.0.113.9 timeout 3601s", "2001:db8::9 timeout 3601s", "elements = { 6379, 3306 }", "delete table inet page_of_swords",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("缺少 %q：\n%s", want, got)
		}
	}
	if strings.Contains(got, "203.0.113.10") {
		t.Error("到期的 IP 不应写入，否则会变成永久封禁")
	}
	if got := nftScript(nil, now); strings.Contains(got, "chain") {
		t.Errorf("没有规则时应只删除整张表：\n%s", got)
	}
}
