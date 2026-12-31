package respond

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

// systemFirewall 使用 nftables。规则放在单独的表中，不影响系统和 Docker 已有的规则。
// 每次都整表替换，保证防火墙与处置记录一致。
type systemFirewall struct{}

func (systemFirewall) add(ctx context.Context, _ rule, active []rule) error { return nft(ctx, active) }

func (systemFirewall) remove(ctx context.Context, _ rule, active []rule) error {
	return nft(ctx, active)
}

// restore 重新写入规则，因为 nftables 的规则在重启后会丢失。
func (systemFirewall) restore(ctx context.Context, active []rule) error { return nft(ctx, active) }

func nft(ctx context.Context, active []rule) error {
	_, err := oscmd.Run(ctx, nftScript(active, time.Now()), "nft", "-f", "-")
	if errors.Is(err, oscmd.ErrNotInstalled) {
		return errors.New("系统中没有 nft 命令，请先安装 nftables")
	}
	return err
}

const privateIPv4 = "{ 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }"

// nftScript 生成整张表。先声明再删除，这样表不存在时也不会报错。
// 使用 prerouting 是为了在 Docker 转发之前生效，否则拦不住发往容器的请求。
// IP 带有剩余时间，由内核到期解除，即使宝剑侍从没有运行也不会一直封禁。
func nftScript(active []rule, now time.Time) string {
	const table = "table inet page_of_swords"
	script := table + "\ndelete " + table + "\n"
	if len(active) == 0 {
		return script
	}
	var v4, v6, ports []string
	for _, r := range active {
		switch {
		case r.port != 0:
			ports = append(ports, fmt.Sprint(r.port))
		case !r.until.After(now): // 已经到期
		case r.ip.Is4():
			v4 = append(v4, element(r, now))
		default:
			v6 = append(v6, element(r, now))
		}
	}
	set := func(name, options string, elements []string) string {
		if len(elements) > 0 {
			options += " elements = { " + strings.Join(elements, ", ") + " };"
		}
		return fmt.Sprintf("\tset %s { %s }\n", name, options)
	}
	return script + table + " {\n" +
		set("blocked4", "type ipv4_addr; flags timeout;", v4) + set("blocked6", "type ipv6_addr; flags timeout;", v6) +
		set("closed", "type inet_service;", ports) + `
	chain inbound {
		type filter hook prerouting priority -300; policy accept;
		iifname "lo" accept
		ip saddr @blocked4 drop
		ip daddr @blocked4 drop
		ip6 saddr @blocked6 drop
		ip6 daddr @blocked6 drop
		ip saddr != ` + privateIPv4 + ` fib daddr type local tcp dport @closed drop
		ip6 saddr 2000::/3 fib daddr type local tcp dport @closed drop
	}
	chain outbound {
		type filter hook output priority -300; policy accept;
		ip daddr @blocked4 drop
		ip6 daddr @blocked6 drop
	}
}
`
}

func element(r rule, now time.Time) string {
	return fmt.Sprintf("%s timeout %ds", r.ip, int(r.until.Sub(now).Seconds())+1)
}
