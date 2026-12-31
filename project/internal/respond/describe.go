package respond

import (
	"fmt"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/redact"
)

var kindNames = map[string]string{
	QuarantineFile: "隔离文件", BlockIP: "封禁 IP", ClosePort: "关闭端口",
	DisableAutostart: "停用自启动项", KillProcess: "结束进程",
}

var statusNames = map[string]string{
	StatusPending: "等待确认", StatusRejected: "已拒绝", StatusDone: "已执行",
	StatusFailed: "执行失败", StatusUndone: "已撤销", StatusExpired: "已到期",
}

// KindName 返回处置种类的中文名。
func KindName(kind string) string { return kindNames[kind] }

// KindName 返回这次处置的中文名。
func (a Action) KindName() string { return kindNames[a.Kind] }

// StatusName 返回处置状态的中文名。
func (a Action) StatusName() string { return statusNames[a.Status] }

// Target 用一句话说明处置对象。它会发送给模型和飞书，所以不含命令行。
func (a Action) Target() string {
	switch {
	case a.File != nil:
		return a.File.Path
	case a.Address != nil:
		return a.Address.IP.String()
	case a.Port != nil && a.Port.Program != "":
		return fmt.Sprintf("%d（%s）", a.Port.Port, a.Port.Program)
	case a.Port != nil:
		return fmt.Sprint(a.Port.Port)
	case a.Autostart != nil:
		return a.Autostart.Name
	case a.Process != nil:
		return fmt.Sprintf("%s（PID %d）", a.Process.Path, a.Process.PID)
	}
	return ""
}

// Details 列出确认前需要知道的信息，含有命令行，只在本机显示。
func (a Action) Details() []string {
	switch {
	case a.File != nil:
		list := []string{
			fmt.Sprintf("大小 %d 字节，修改于 %s", a.File.Size, a.File.ModifiedAt.Format(time.DateTime)),
			"SHA256 " + a.File.SHA256,
		}
		if len(a.File.Running) > 0 {
			list = append(list, fmt.Sprintf("正在运行（PID %s），要先结束进程才能隔离", joinPIDs(a.File.Running)))
		}
		return list
	case a.Address != nil && !a.Address.Until.IsZero():
		return []string{"解封时间 " + a.Address.Until.Format(time.DateTime)}
	case a.Autostart != nil:
		return []string{"运行用户 " + a.Autostart.User, "命令 " + redact.Command(a.Autostart.Command)}
	case a.Process != nil:
		list := []string{
			fmt.Sprintf("启动于 %s，父进程 %d", a.Process.StartedAt.Format(time.DateTime), a.Process.PPID),
			"命令行 " + a.Process.Command,
		}
		for _, c := range a.Process.Connections {
			list = append(list, fmt.Sprintf("连接 %s %s %s", c.State, c.Local, c.Remote))
		}
		return list
	}
	return nil
}

// Impact 说明执行后的影响。
func (a Action) Impact() string {
	switch a.Kind {
	case QuarantineFile:
		return "文件会移到隔离区。如果网站或其他软件需要它，相应的功能可能会出错。"
	case BlockIP:
		return fmt.Sprintf("这个 IP 在 %d 小时内无法访问本机，本机也无法访问它。多人共用这个 IP 时会一起受影响。", int(blockTime.Hours()))
	case ClosePort:
		return "公网无法再访问这个端口，本机和内网不受影响。"
	case DisableAutostart:
		return "以后不再自动运行，正在运行的程序不受影响。"
	case KillProcess:
		return "进程会立即结束，没有保存的数据会丢失。如果它设置了自启动，可能会再次出现。"
	}
	return ""
}

// CanUndo 表示执行后可以撤销。
func (a Action) CanUndo() bool { return a.Kind != KillProcess }
