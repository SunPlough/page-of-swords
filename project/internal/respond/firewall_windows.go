package respond

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

// systemFirewall 使用 Windows 防火墙，每条规则按处置编号命名。规则重启后仍然有效。
type systemFirewall struct{}

// publicAddresses 是公网地址，用来只拦截来自公网的访问。
const publicAddresses = "1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-169.253.255.255," +
	"169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,2000::/3"

func (f systemFirewall) add(ctx context.Context, r rule, _ []rule) error {
	if err := firewallEnabled(); err != nil {
		return err
	}
	for _, args := range netshAdd(r) {
		if _, err := oscmd.Run(ctx, "", "netsh.exe", args...); err != nil {
			f.remove(ctx, r, nil) // 清掉只添加了一半的规则
			return fmt.Errorf("添加防火墙规则失败，请确认以管理员身份运行：%w", err)
		}
	}
	return nil
}

func (systemFirewall) remove(ctx context.Context, r rule, _ []rule) error {
	run := func(verb string) error {
		_, err := oscmd.Run(ctx, "", "netsh.exe", "advfirewall", "firewall", verb, "rule", "name="+ruleName(r))
		return err
	}
	err := run("delete")
	if err != nil && run("show") == nil { // 规则不存在时查询也会失败，说明已经被人删除，不算错误
		return fmt.Errorf("删除防火墙规则 %s 失败，请确认以管理员身份运行：%w", ruleName(r), err)
	}
	return nil
}

func (systemFirewall) restore(context.Context, []rule) error { return nil }

func ruleName(r rule) string { return fmt.Sprintf("PageOfSwords-%d", r.id) }

func netshAdd(r rule) [][]string {
	base := []string{"advfirewall", "firewall", "add", "rule", "name=" + ruleName(r), "action=block", "profile=any"}
	with := func(args ...string) []string { return append(base[:len(base):len(base)], args...) }
	if r.port != 0 {
		return [][]string{with("dir=in", "protocol=TCP", fmt.Sprintf("localport=%d", r.port), "remoteip="+publicAddresses)}
	}
	return [][]string{with("dir=in", "remoteip="+r.ip.String()), with("dir=out", "remoteip="+r.ip.String())}
}

// firewallEnabled 检查防火墙是否打开。关闭时规则能添加成功，但不会生效。
func firewallEnabled() error {
	for _, profile := range []string{"StandardProfile", "PublicProfile", "DomainProfile"} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE,
			`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+profile, registry.QUERY_VALUE)
		if err != nil {
			return fmt.Errorf("无法确认 Windows 防火墙是否打开：%w", err)
		}
		value, _, err := key.GetIntegerValue("EnableFirewall")
		key.Close()
		if err != nil {
			return fmt.Errorf("无法确认 Windows 防火墙是否打开：%w", err)
		}
		if value == 0 {
			return errors.New("Windows 防火墙没有打开，规则不会生效，请先打开防火墙")
		}
	}
	return nil
}
