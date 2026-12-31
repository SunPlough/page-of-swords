package respond

import (
	"io/fs"
	"net/netip"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/monitor"
)

// 处置的种类。新增时同步 Kinds。
const (
	QuarantineFile   = "quarantine_file"
	BlockIP          = "block_ip"
	ClosePort        = "close_port"
	DisableAutostart = "disable_autostart"
	KillProcess      = "kill_process"
)

// Kinds 是全部的处置种类。
var Kinds = []string{QuarantineFile, BlockIP, ClosePort, DisableAutostart, KillProcess}

// 处置的状态。
const (
	StatusPending  = "pending"  // 等待人工确认
	StatusRejected = "rejected" // 维护者拒绝
	StatusDone     = "done"     // 已执行
	StatusFailed   = "failed"   // 执行失败
	StatusUndone   = "undone"   // 执行后被维护者撤销
	StatusExpired  = "expired"  // 封禁到期，已自动解除
)

// Request 是一次处置申请。Target 按种类分别是文件路径、IP、端口、自启动项编号或进程号。
type Request struct {
	Kind, Target, Reason string
}

// Action 是一次处置，从申请到执行的全过程都记录在这里。
type Action struct {
	ID        int       `json:"id"`
	Kind      string    `json:"kind"`
	Status    string    `json:"status"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	// Auto 表示程序核实证据后自动执行，没有经过人工确认。
	Auto bool `json:"auto,omitempty"`
	// Evidence 是程序在本机核实的结果，或不能自动执行的原因。
	Evidence string `json:"evidence,omitempty"`

	// 处置对象，按种类只填一个。内容由程序读取，不由模型提供。
	File      *FileTarget      `json:"file,omitempty"`
	Address   *AddressTarget   `json:"address,omitempty"`
	Port      *PortTarget      `json:"port,omitempty"`
	Autostart *AutostartTarget `json:"autostart,omitempty"`
	Process   *ProcessTarget   `json:"process,omitempty"`

	DecidedAt time.Time `json:"decided_at,omitzero"`
	DecidedBy string    `json:"decided_by,omitempty"`
	Result    string    `json:"result,omitempty"`
}

// FileTarget 是要隔离的文件。
type FileTarget struct {
	Path       string      `json:"path"`
	Size       int64       `json:"size"`
	SHA256     string      `json:"sha256"`
	Mode       fs.FileMode `json:"mode"`
	ModifiedAt time.Time   `json:"modified_at"`
	// Running 是申请时正在运行这个文件的进程，要先结束它们才能隔离。
	Running []int `json:"running,omitempty"`
}

// AddressTarget 是要封禁的 IP。
type AddressTarget struct {
	IP netip.Addr `json:"ip"`
	// Until 是自动解封的时间，执行时才填写。
	Until time.Time `json:"until,omitzero"`
}

// PortTarget 是要关闭的端口。
type PortTarget struct {
	Port uint16 `json:"port"`
	// Program 是正在使用这个端口的程序。
	Program string `json:"program,omitempty"`
}

// AutostartTarget 是要停用的自启动项。
type AutostartTarget struct {
	investigate.Autostart
}

// ProcessTarget 是要结束的进程，同时保留它的命令行和连接作为证据。
type ProcessTarget struct {
	monitor.Process
	Command     string               `json:"command,omitempty"`
	Connections []monitor.Connection `json:"connections,omitempty"`
}

// sameTarget 判断两次处置是否针对同一个对象。文件或命令的内容变了就算不同的对象。
func (a Action) sameTarget(b Action) bool {
	switch {
	case a.File != nil && b.File != nil:
		return strings.EqualFold(a.File.Path, b.File.Path) && a.File.SHA256 == b.File.SHA256
	case a.Address != nil && b.Address != nil:
		return a.Address.IP == b.Address.IP
	case a.Port != nil && b.Port != nil:
		return a.Port.Port == b.Port.Port
	case a.Autostart != nil && b.Autostart != nil:
		return a.Autostart.ID == b.Autostart.ID && a.Autostart.Command == b.Autostart.Command
	case a.Process != nil && b.Process != nil:
		return a.Process.Same(b.Process.Process)
	}
	return false
}
