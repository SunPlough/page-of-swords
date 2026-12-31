// Package service 把各个组件组装起来，供命令行和控制台使用。
package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/agent"
	"github.com/SunPlough/page-of-swords/project/internal/alert"
	"github.com/SunPlough/page-of-swords/project/internal/autorepair"
	"github.com/SunPlough/page-of-swords/project/internal/config"
	"github.com/SunPlough/page-of-swords/project/internal/feishu"
	"github.com/SunPlough/page-of-swords/project/internal/llm"
	"github.com/SunPlough/page-of-swords/project/internal/monitor"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
	"github.com/SunPlough/page-of-swords/project/internal/store"
	"github.com/SunPlough/page-of-swords/project/internal/tools"
)

// Parts 是按一份配置组装好的组件。
type Parts struct {
	Config    config.Config
	Responder *respond.Responder
	Alerts    *alert.Log
	Bot       *feishu.Bot // 没有配置飞书时为空
	log       *log.Logger
}

// Build 按配置组装组件，不需要大模型的密钥。
func Build(cfg config.Config, logger *log.Logger) (*Parts, error) {
	trusted, err := cfg.Agent.TrustedPrefixes()
	if err != nil {
		return nil, err
	}
	responder, err := respond.New(respond.Options{SiteDirs: cfg.Agent.SiteDirs, DataDir: cfg.Agent.DataDir, TrustedIPs: trusted})
	if err != nil {
		return nil, err
	}
	p := &Parts{Config: cfg, Responder: responder, Alerts: alert.NewLog(cfg.Agent.DataDir), log: logger}
	if cfg.Feishu.Webhook != "" {
		if p.Bot, err = feishu.New(cfg.Feishu); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Agent 创建主控智能体。没有填写密钥时返回 llm.ErrNotConfigured。
func (p *Parts) Agent() (*agent.Agent, error) {
	model, err := llm.New(p.Config.LLM)
	if err != nil {
		return nil, err
	}
	cfg := p.Config.Agent
	repairer := &autorepair.Repairer{
		Responder: p.Responder, Kinds: cfg.AutoRepair, SiteDirs: cfg.SiteDirs, AccessLogs: cfg.AccessLogs,
		Releasing: p.releasing, Notify: p.notifyAction,
	}
	return &agent.Agent{
		Model: model,
		Tools: tools.New(tools.Deps{
			SiteDirs: cfg.SiteDirs, AccessLogs: cfg.AccessLogs, Alerts: p.Alerts, Notify: p.notifyAlert, Proposer: repairer,
		}),
		SiteDirs: cfg.SiteDirs,
		Alerts:   p.Alerts,
		Actions:  p.Responder.Actions,
		Log:      p.log,
		Report:   func(agent.Round) {},
	}, nil
}

func (p *Parts) monitorDir() string { return filepath.Join(p.Config.Agent.DataDir, "monitor") }

// OpenStore 打开常驻监控的数据库，用完要关闭。
func (p *Parts) OpenStore() (*store.Store, error) { return store.Open(p.monitorDir()) }

// Monitored 表示常驻监控运行过。
func (p *Parts) Monitored() bool {
	_, err := os.Stat(p.monitorDir())
	return !errors.Is(err, fs.ErrNotExist)
}

func (p *Parts) releasing() (bool, error) {
	if !p.Monitored() {
		return false, nil
	}
	s, err := p.OpenStore()
	if err != nil {
		return false, err
	}
	defer s.Close()
	return monitor.Releasing(s, time.Now())
}

func (p *Parts) notifyAlert(a alert.Alert) {
	p.log.Printf("★ 报警（%s）%s\n%s", a.Level, a.Title, a.Detail)
	p.send(alertCard(a))
}

func alertCard(a alert.Alert) (color, title, body string) {
	color = map[string]string{"严重": "red", "警告": "orange"}[a.Level]
	if color == "" {
		color = "blue"
	}
	return color, a.Level + "，" + a.Title, a.Detail + "\n\n报警时间：" + a.Time.Format(time.DateTime)
}

func (p *Parts) notifyAction(a respond.Action) {
	about := fmt.Sprintf("%s：%s\n理由：%s\n核实结果：%s\n", a.KindName(), a.Target(), a.Reason, a.Evidence)
	color, title := "green", "已自动"+a.KindName()
	switch a.Status {
	case respond.StatusDone:
		about += fmt.Sprintf("执行结果：%s\n", a.Result)
		if a.CanUndo() {
			about += fmt.Sprintf("如果判断有误，可以在控制台撤销，或运行 page-of-swords undo %d", a.ID)
		}
	case respond.StatusFailed:
		color, title = "orange", a.KindName()+"失败"
		about += "失败原因：" + a.Result
	default:
		color, title = "orange", "需要你确认是否"+a.KindName()
		about += fmt.Sprintf("请在控制台确认，或运行 page-of-swords approve %d", a.ID)
	}
	p.log.Printf("★ %s\n%s", title, about)
	p.send(color, title, about)
}

// send 发送飞书消息。发送失败只记录下来，不影响检查和处置。
func (p *Parts) send(color, title, body string) {
	if p.Bot == nil {
		return
	}
	if err := p.Bot.Send(context.Background(), color, title, body); err != nil {
		p.log.Print(err)
	}
}
