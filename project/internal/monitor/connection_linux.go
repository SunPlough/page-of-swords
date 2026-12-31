package monitor

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

var tcpStates = map[string]string{"0A": StateListen, "02": StateConnecting, "01": StateEstablished}

// Connections 列出当前的监听端口和 TCP 连接。
func Connections() ([]Connection, error) {
	owners := socketOwners()
	var list []Connection
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) { // 系统可能关闭了 IPv6
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("读取网络连接失败：%w", err)
		}
		part, err := parseTCP(string(data), owners)
		if err != nil {
			return nil, fmt.Errorf("解析 %s 失败：%w", path, err)
		}
		list = append(list, part...)
	}
	return list, nil
}

// parseTCP 解析 /proc/net/tcp 或 /proc/net/tcp6，owners 是套接字编号到 PID 的对应关系。
func parseTCP(data string, owners map[string]int) ([]Connection, error) {
	var list []Connection
	for i, line := range strings.Split(strings.TrimSpace(data), "\n") {
		if i == 0 { // 表头
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, errors.New("格式有误")
		}
		state, ok := tcpStates[fields[3]]
		if !ok {
			continue
		}
		local, err := parseAddr(fields[1])
		if err != nil {
			return nil, err
		}
		remote, err := parseAddr(fields[2])
		if err != nil {
			return nil, err
		}
		list = append(list, newConnection(state, local, remote, owners[fields[9]]))
	}
	return list, nil
}

// parseAddr 解析形如 0100007F:0050 的地址。地址每 4 字节一组，组内按小端序存放。
func parseAddr(s string) (netip.AddrPort, error) {
	host, port, _ := strings.Cut(s, ":")
	raw, err := hex.DecodeString(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for group := range slices.Chunk(raw, 4) {
		slices.Reverse(group)
	}
	ip, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("地址有误：%q", s)
	}
	n, err := strconv.ParseUint(port, 16, 16)
	return netip.AddrPortFrom(ip, uint16(n)), err
}

// socketOwners 找出每个套接字属于哪个进程。读取其他用户的进程需要 root 权限，读不到的会跳过。
func socketOwners() map[string]int {
	owners := map[string]int{}
	paths, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, path := range paths {
		target, err := os.Readlink(path)
		if err != nil {
			continue
		}
		if inode, ok := strings.CutPrefix(target, "socket:["); ok {
			pid, _ := strconv.Atoi(strings.Split(path, "/")[2])
			owners[strings.TrimSuffix(inode, "]")] = pid
		}
	}
	return owners
}
