package respond

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/redact"
)

// protectedStarts 是不允许停用的自启动项，停用后可能无法登录服务器，或网站无法启动。
var protectedStarts = []string{
	"ssh", "sshd", "networking", "network", "networkmanager", "cron", "crond", "docker", "containerd", "firewalld", "ufw", "nftables",
	"nginx", "apache2", "httpd", "caddy", "mysql", "mysqld", "mariadb", "postgresql", "redis", "redis-server", "mongod", "w3svc", "was",
}

func prepareAutostart(ctx context.Context, id string) (Action, error) {
	item, err := findAutostart(ctx, id)
	if err != nil {
		return Action{}, err
	}
	name := strings.TrimSuffix(strings.ToLower(item.Name), ".service")
	service := item.Kind == investigate.StartSystemd || item.Kind == investigate.StartService
	if service && (slices.Contains(protectedStarts, name) || strings.HasPrefix(name, "systemd-") || strings.HasPrefix(name, "php")) {
		return Action{}, fmt.Errorf("%s 是受保护的服务，不能停用，请人工核实", item.Name)
	}
	return Action{Autostart: &AutostartTarget{item}}, nil
}

// findAutostart 按编号查找。重新读取系统中的列表，保证对象真实存在且没有变化。
func findAutostart(ctx context.Context, id string) (investigate.Autostart, error) {
	list, _, err := investigate.Autostarts(ctx)
	if err != nil {
		return investigate.Autostart{}, err
	}
	for _, item := range list {
		if item.ID == id {
			return item, nil
		}
	}
	return investigate.Autostart{}, errors.New("没有这个自启动项，请使用 list_autostart 返回的 id")
}

func disableAutostart(ctx context.Context, a *Action) (string, error) {
	item, err := findAutostart(ctx, a.Autostart.ID)
	if err != nil {
		return "", err
	}
	if item.Command != a.Autostart.Command {
		return "", fmt.Errorf("自启动项的命令在申请之后变成了 %s，没有执行，请重新检查", redact.Command(item.Command))
	}
	return "已停用", setAutostart(ctx, item, false)
}

func enableAutostart(ctx context.Context, a Action) (string, error) {
	return "已重新启用", setAutostart(ctx, a.Autostart.Autostart, true)
}
