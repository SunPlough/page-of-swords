package respond

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/monitor"
	"github.com/SunPlough/page-of-swords/project/internal/redact"
)

// protectedNames 是不允许结束的程序：系统关键进程、远程登录服务和数据库。
// 恶意程序可能冒用这些名字，此时同样拒绝，由维护者人工核实。
var protectedNames = []string{
	"init", "systemd", "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-networkd", "systemd-resolved",
	"dbus-daemon", "dbus-broker", "sshd", "sshd-session", "networkmanager", "dockerd", "containerd",
	"system", "registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "dwm", "explorer", "termservice",
	"mysqld", "mariadbd", "postgres", "redis-server", "sqlservr",
}

// webServers 是网站主进程，不允许结束，也不允许关闭它们使用的端口。
var webServers = []string{"nginx", "apache2", "httpd", "w3wp", "caddy", "lighttpd", "litespeed", "openlitespeed"}

func prepareKill(_ context.Context, target string) (Action, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(target))
	if err != nil {
		return Action{}, fmt.Errorf("进程号有误：%q", target)
	}
	p, err := monitor.FindProcess(pid)
	if err != nil {
		return Action{}, err
	}
	if err := checkKillable(p); err != nil {
		return Action{}, err
	}
	connections, err := monitor.Connections()
	if err != nil {
		return Action{}, err
	}
	connections = slices.DeleteFunc(connections, func(c monitor.Connection) bool { return c.PID != pid })
	command := redact.Command(monitor.CommandLine(pid)) // 只留在本机作为证据，不发送出去
	return Action{Process: &ProcessTarget{p, command, connections}}, nil
}

// kill 结束进程，并确认它已经退出。
func kill(_ context.Context, a *Action) (string, error) {
	target := a.Process.Process
	// 先取得进程句柄再核对身份，核对之后 PID 就不会被别的进程顶替。
	handle, err := os.FindProcess(target.PID)
	if err != nil {
		return "", fmt.Errorf("找不到进程 %d，可能已经退出：%w", target.PID, err)
	}
	defer handle.Release()
	now, err := monitor.FindProcess(target.PID)
	if err != nil {
		return "", err
	}
	if !now.Same(target) {
		return "", fmt.Errorf("进程 %d 已经不是申请时的那个，没有执行", target.PID)
	}
	if err := checkKillable(now); err != nil {
		return "", err
	}
	if err := handle.Kill(); err != nil {
		return "", fmt.Errorf("结束进程失败：%w", err)
	}
	for range 30 {
		p, err := monitor.FindProcess(target.PID)
		if errors.Is(err, monitor.ErrProcessNotFound) || err == nil && !p.Same(target) {
			return "进程已退出", nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", errors.New("已发出结束指令，但进程 3 秒后仍在运行")
}

func checkKillable(p monitor.Process) error {
	if p.Path == "" || p.StartedAt.IsZero() {
		return errors.New("读不到该进程的完整信息，无法确认身份，可能需要管理员权限")
	}
	if isProtected(p) {
		return fmt.Errorf("%s 是受保护的程序，不能结束，请人工核实", programName(p))
	}
	ancestor, err := isSelfOrAncestor(p.PID)
	if err != nil {
		return err
	}
	if ancestor {
		return errors.New("不能结束宝剑侍从自身，或启动它的程序")
	}
	return nil
}

func isProtected(p monitor.Process) bool {
	name := programName(p)
	return p.PID <= 4 || slices.Contains(protectedNames, name) || slices.Contains(webServers, name) || strings.HasPrefix(name, "php-fpm")
}

// programName 取程序文件名而不是进程名，因为进程可以随意修改自己的名字。
func programName(p monitor.Process) string {
	name := strings.ToLower(filepath.Base(strings.TrimSuffix(p.Path, " (deleted)")))
	return strings.TrimSuffix(name, ".exe")
}

func isSelfOrAncestor(pid int) (bool, error) {
	list, err := monitor.Processes()
	if err != nil {
		return false, err
	}
	parents := make(map[int]int, len(list))
	for _, p := range list {
		parents[p.PID] = p.PPID
	}
	current := os.Getpid()
	for range list { // Windows 的父进程编号可能被重复使用而形成环，限制查找次数
		if current == pid {
			return true, nil
		}
		parent, ok := parents[current]
		if !ok {
			return false, nil
		}
		current = parent
	}
	return false, nil
}
