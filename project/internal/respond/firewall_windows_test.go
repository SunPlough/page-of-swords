package respond

import (
	"net/netip"
	"slices"
	"testing"
)

func TestNetshRules(t *testing.T) {
	block := netshAdd(rule{id: 3, ip: netip.MustParseAddr("203.0.113.9")})
	if len(block) != 2 || !slices.Contains(block[0], "dir=in") || !slices.Contains(block[1], "dir=out") {
		t.Errorf("封禁 IP 应包含两个方向：%v", block)
	}
	for _, args := range block {
		if !slices.Contains(args, "name=PageOfSwords-3") || !slices.Contains(args, "remoteip=203.0.113.9") {
			t.Errorf("%v", args)
		}
	}
	port := netshAdd(rule{id: 4, port: 6379})
	if len(port) != 1 || !slices.Contains(port[0], "localport=6379") || !slices.Contains(port[0], "remoteip="+publicAddresses) {
		t.Errorf("关闭端口应只拦截公网：%v", port)
	}
}
