package respond

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/monitor"
)

// blockTime 是封禁的时长。攻击者经常更换 IP，长期封禁只会误伤之后使用它的人。
const blockTime = 24 * time.Hour

var (
	webPorts    = []uint16{80, 443}
	remotePorts = []uint16{22, 3389, 5985, 5986} // SSH、远程桌面和 Windows 远程管理
	smbPorts    = []uint16{135, 137, 138, 139, 445}
)

func (r *Responder) prepareBlock(_ context.Context, target string) (Action, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(target))
	if err != nil {
		return Action{}, fmt.Errorf("IP 地址有误：%q", target)
	}
	ip = ip.Unmap().WithZone("")
	return Action{Address: &AddressTarget{IP: ip}}, r.checkBlockable(ip)
}

func (r *Responder) checkBlockable(ip netip.Addr) error {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return errors.New("只能封禁公网 IP。如果访问日志里都是内网地址，说明前面有反向代理或 CDN，需要在那里处理")
	}
	if slices.ContainsFunc(r.TrustedIPs, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		return errors.New("这个 IP 在 agent.trusted_ips 中，不能封禁")
	}
	connections, err := monitor.Connections()
	if err != nil {
		return err
	}
	remote := append(slices.Clone(remotePorts), sshPorts(connections)...)
	for _, c := range connections {
		if c.State == monitor.StateListen || c.Remote.Addr().WithZone("") != ip {
			continue
		}
		if slices.Contains(remote, c.Local.Port()) {
			return errors.New("这个 IP 正在远程登录本机，可能是维护者，请人工核实")
		}
		if c.PID == os.Getpid() {
			return errors.New("宝剑侍从正在使用这个 IP，例如连接大模型，不能封禁")
		}
	}
	return nil
}

// sshPorts 找出 SSH 服务使用的端口，因为它可能不是 22。
func sshPorts(connections []monitor.Connection) []uint16 {
	var ports []uint16
	for _, c := range connections {
		if c.State == monitor.StateListen && strings.HasPrefix(listener(c), "sshd") {
			ports = append(ports, c.Local.Port())
		}
	}
	return ports
}

func listener(c monitor.Connection) string {
	p, err := monitor.FindProcess(c.PID)
	if err != nil {
		return ""
	}
	return programName(p)
}

func (r *Responder) block(ctx context.Context, a *Action) (string, error) {
	if err := r.checkBlockable(a.Address.IP); err != nil {
		return "", err
	}
	a.Address.Until = time.Now().Add(blockTime).Truncate(time.Second)
	if err := r.addRule(ctx, *a); err != nil {
		return "", err
	}
	return "已封禁，到 " + a.Address.Until.Format(time.DateTime) + " 自动解除", nil
}

func (r *Responder) unblock(ctx context.Context, a Action) (string, error) {
	return "已解除封禁", r.removeRule(ctx, a)
}

func (r *Responder) preparePort(_ context.Context, target string) (Action, error) {
	port, err := strconv.ParseUint(strings.TrimSpace(target), 10, 16)
	if err != nil || port == 0 {
		return Action{}, fmt.Errorf("端口有误：%q", target)
	}
	program, err := checkClosable(uint16(port))
	return Action{Port: &PortTarget{Port: uint16(port), Program: program}}, err
}

// checkClosable 检查端口能否关闭，并返回使用它的程序。
func checkClosable(port uint16) (program string, err error) {
	if slices.Contains(webPorts, port) || slices.Contains(remotePorts, port) {
		return "", errors.New("网站端口和远程登录端口不能关闭")
	}
	connections, err := monitor.Connections()
	if err != nil {
		return "", err
	}
	exposed := false
	for _, c := range connections {
		if c.State != monitor.StateListen || c.Local.Port() != port || c.Local.Addr().IsLoopback() {
			continue
		}
		exposed = true
		program = listener(c)
		if slices.Contains(webServers, program) || strings.HasPrefix(program, "sshd") {
			return "", fmt.Errorf("%s 正在使用这个端口，关闭后网站或远程登录会中断", program)
		}
		if c.PID == 4 && !slices.Contains(smbPorts, port) { // IIS 的端口由系统内核监听
			return "", errors.New("这个端口由系统内核监听，可能是 IIS 网站，请人工核实")
		}
	}
	if !exposed {
		return "", errors.New("没有程序在对外监听这个端口")
	}
	return program, nil
}

func (r *Responder) closePort(ctx context.Context, a *Action) (string, error) {
	if _, err := checkClosable(a.Port.Port); err != nil {
		return "", err
	}
	return "已阻止公网访问", r.addRule(ctx, *a)
}

func (r *Responder) openPort(ctx context.Context, a Action) (string, error) {
	return "已恢复公网访问", r.removeRule(ctx, a)
}
