package tools

import (
	"context"
	"errors"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

// repair 创建一个处置工具。五种处置的参数相同，只是对象的含义不同。
func repair(p Proposer, kind, description, target string) Tool {
	type args struct {
		Target string `json:"target"`
		Reason string `json:"reason"`
	}
	return Tool{
		Kind:        KindRespond,
		Name:        kind,
		Description: description + "程序会在本机核实，证据充足时立即执行，否则等待维护者确认，结果见 status。",
		parameters: `{"type":"object","properties":{` +
			`"target":{"type":"string","description":"` + target + `"},` +
			`"reason":{"type":"string","description":"为什么要这样处置，依据是什么"}},"required":["target","reason"]}`,
		run: withArgs(func(ctx context.Context, in args) (any, error) {
			if strings.TrimSpace(in.Reason) == "" {
				return nil, errors.New("reason 不能为空")
			}
			a, err := p.Propose(ctx, respond.Request{Kind: kind, Target: in.Target, Reason: in.Reason})
			if err != nil {
				return nil, err
			}
			return map[string]any{"id": a.ID, "status": a.StatusName(), "evidence": a.Evidence, "result": a.Result}, nil
		}),
	}
}

func quarantineFile(p Proposer) Tool {
	return repair(p, respond.QuarantineFile,
		"把本机任意位置的一个可疑文件移到隔离区，可以撤销。只用于来历不明的文件，网站原有的文件被篡改时应建议从备份恢复。"+
			"系统文件受保护，不能隔离。正在运行的程序要先结束进程才能隔离。",
		"文件的完整路径")
}

func blockIP(p Proposer) Tool {
	return repair(p, respond.BlockIP,
		"封禁一个公网 IP，24 小时后自动解除，可以撤销。用于正在猜测密码或攻击网站的来源。",
		"要封禁的 IP")
}

func closePort(p Proposer) Tool {
	return repair(p, respond.ClosePort,
		"阻止公网访问一个端口，本机和内网不受影响，可以撤销。用于对公网开放的数据库等服务，不能关闭网站和远程登录端口。",
		"端口号，例如 6379")
}

func disableAutostart(p Proposer) Tool {
	return repair(p, respond.DisableAutostart,
		"停用一个可疑的开机启动项或定时任务，可以撤销。不会结束正在运行的程序。",
		"list_autostart 返回的 id")
}

func killProcess(p Proposer) Tool {
	return repair(p, respond.KillProcess,
		"结束一个可疑进程，无法撤销。系统关键进程、数据库和网站主进程受保护，不能结束。",
		"list_processes 返回的 pid")
}
