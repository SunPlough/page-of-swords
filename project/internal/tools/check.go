package tools

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/monitor"
)

// maxItems 限制一次返回的条数，避免占满模型的上下文。
const maxItems = 400

const (
	noParameters   = `{"type":"object","properties":{}}`
	hoursParameter = `"hours":{"type":"integer","description":"查看最近多少小时，1 到 720","minimum":1,"maximum":720}`
)

var errNoSite = errors.New("维护者还没有在 agent.site_dirs 中填写网站目录，无法检查")

func hoursAgo(hours int) (time.Time, error) {
	if hours < 1 || hours > 720 {
		return time.Time{}, errors.New("hours 必须在 1 到 720 之间")
	}
	return time.Now().Add(-time.Duration(hours) * time.Hour), nil
}

// page 是检查结果。Omitted 大于 0 时，模型能知道自己没有看到全部内容。
type page[T any] struct {
	Items      []T `json:"items"`
	Omitted    int `json:"omitted,omitempty"`
	Unreadable int `json:"unreadable,omitempty"`
}

func newPage[T any](items []T) page[T] {
	n := min(len(items), maxItems)
	// 复制到新切片，保证没有内容时输出 [] 而不是 null。
	return page[T]{Items: append([]T{}, items[:n]...), Omitted: len(items) - n}
}

func listProcesses() Tool {
	return Tool{
		Kind: KindCheck,
		Name: "list_processes",
		Description: "列出当前的进程，按 CPU 占用从高到低排列。cpu_percent 以单个核心为 100%。" +
			"path 或 started_at 缺失表示没有权限读取。Linux 上 path 末尾的 (deleted) 表示程序文件已被删除。",
		parameters: noParameters,
		run: withArgs(func(ctx context.Context, _ struct{}) (any, error) {
			list, err := monitor.ProcessesWithCPU(ctx)
			if err != nil {
				return nil, err
			}
			slices.SortStableFunc(list, func(a, b monitor.Process) int { return cmp.Compare(b.CPUPercent, a.CPUPercent) })
			return newPage(list), nil
		}),
	}
}

func listConnections() Tool {
	return Tool{
		Kind: KindCheck,
		Name: "list_connections",
		Description: "列出监听中的 TCP 端口，以及与外部地址的 TCP 连接，监听端口排在前面。不含本机程序之间的连接。" +
			"local 为 0.0.0.0 或 [::] 表示监听所有网卡，但防火墙仍可能拦住外部访问。pid 可与 list_processes 对照。",
		parameters: noParameters,
		run: withArgs(func(context.Context, struct{}) (any, error) {
			list, err := monitor.Connections()
			if err != nil {
				return nil, err
			}
			list = slices.DeleteFunc(list, monitor.Connection.LocalOnly)
			slices.SortStableFunc(list, func(a, b monitor.Connection) int { return listenFirst(a) - listenFirst(b) })
			return newPage(list), nil
		}),
	}
}

func listenFirst(c monitor.Connection) int {
	if c.State == monitor.StateListen {
		return 0
	}
	return 1
}

func listRecentScripts(siteDirs []string) Tool {
	type args struct {
		Hours int `json:"hours"`
	}
	return Tool{
		Kind: KindCheck,
		Name: "list_recent_scripts",
		Description: "列出网站目录中最近修改过的脚本和服务器配置文件，最新的排在前面。只提供路径、大小和修改时间，不提供内容。" +
			"修改时间可以被攻击者伪造。unreadable 是没有权限读取的数量。",
		parameters: `{"type":"object","properties":{` + hoursParameter + `},"required":["hours"]}`,
		run: withArgs(func(ctx context.Context, in args) (any, error) {
			if len(siteDirs) == 0 {
				return nil, errNoSite
			}
			since, err := hoursAgo(in.Hours)
			if err != nil {
				return nil, err
			}
			files, unreadable, err := monitor.RecentScripts(ctx, siteDirs, since)
			if err != nil {
				return nil, err
			}
			result := newPage(files)
			result.Unreadable = unreadable
			return result, nil
		}),
	}
}
