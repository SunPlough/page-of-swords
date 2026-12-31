package monitor

import "net/netip"

// 连接的状态。只关注正在监听、正在连接和已经连上的，其余状态不返回。
const (
	StateListen      = "listen"
	StateConnecting  = "connecting"
	StateEstablished = "established"
)

// Connection 是一条 TCP 连接或一个监听端口。
type Connection struct {
	State string         `json:"state"`
	Local netip.AddrPort `json:"local"`
	// Remote 在监听端口上为零值。
	Remote netip.AddrPort `json:"remote,omitzero"`
	// PID 在权限不足时为 0。
	PID int `json:"pid,omitempty"`
}

// LocalOnly 表示这是本机程序之间的连接。
func (c Connection) LocalOnly() bool {
	return c.State != StateListen && c.Remote.Addr().IsLoopback()
}

func newConnection(state string, local, remote netip.AddrPort, pid int) Connection {
	c := Connection{State: state, Local: unmap(local), PID: pid}
	if state != StateListen {
		c.Remote = unmap(remote)
	}
	return c
}

// unmap 把 ::ffff:1.2.3.4 形式的地址还原为 IPv4。
func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}
