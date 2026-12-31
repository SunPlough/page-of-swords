// Package cli 解析命令行，并把命令交给对应的功能执行。
package cli

import (
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
)

const usage = `Page of Swords · 宝剑侍从（开发中）

用法：
  page-of-swords [-config 配置文件] <命令>

命令：
  monitor         启动常驻监控，不使用大模型，按 Ctrl+C 停止
  events [编号]   列出最近的可疑事件，写上编号则显示详细经过
  ok <编号>       把可疑事件记为正常
  release [分钟]  发布网站前运行，期间不提醒脚本变化，默认 30 分钟
  run             启动主控智能体和控制台，定时检查服务器，按 Ctrl+C 停止
  check           立即检查一次
  tools           列出智能体可以使用的工具
  actions         列出自动执行和等待确认的处置
  approve <编号>  查看等待确认的处置，确认后执行
  reject <编号>   拒绝等待确认的处置
  undo <编号>     撤销已执行的处置，结束进程无法撤销
  ask <问题>      向大模型提问，用来确认配置是否可用

选项：
  -config    配置文件路径，默认为当前目录下的 config.json
`

// Run 执行一条命令，args 不含程序名。
func Run(args []string) error {
	flags := flag.NewFlagSet("page-of-swords", flag.ExitOnError)
	flags.Usage = func() { fmt.Fprint(flags.Output(), usage) }
	configPath := flags.String("config", "config.json", "")
	flags.Parse(args) // 选项有误时会显示用法并退出

	if flags.NArg() == 0 {
		flags.Usage()
		return nil
	}
	command, rest := flags.Arg(0), flags.Args()[1:]
	switch command {
	case "monitor":
		return watch(*configPath)
	case "events":
		return events(*configPath, rest)
	case "ok":
		return markOK(*configPath, rest)
	case "release":
		return release(*configPath, rest)
	case "run":
		return run(*configPath)
	case "check":
		return check(*configPath)
	case "tools":
		return listTools()
	case "actions":
		return listActions(*configPath)
	case "approve":
		return withID(rest, func(id int) error { return approve(*configPath, id) })
	case "reject":
		return withID(rest, func(id int) error { return reject(*configPath, id) })
	case "undo":
		return withID(rest, func(id int) error { return undo(*configPath, id) })
	case "ask":
		return ask(*configPath, strings.Join(rest, " "))
	default:
		return fmt.Errorf("未知命令 %q，运行 page-of-swords -h 查看用法", command)
	}
}

func withID(args []string, f func(id int) error) error {
	if len(args) == 1 {
		if id, err := strconv.Atoi(args[0]); err == nil {
			return f(id)
		}
	}
	return errors.New("请写上一个处置编号，运行 page-of-swords actions 查看")
}
