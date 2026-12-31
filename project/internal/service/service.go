package service

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/agent"
	"github.com/SunPlough/page-of-swords/project/internal/config"
	"github.com/SunPlough/page-of-swords/project/internal/llm"
)

// Service 是常驻运行的智能体，可以在运行中修改设置。
type Service struct {
	configPath string
	log        *log.Logger
	wake       chan string

	mu      sync.Mutex
	parts   *Parts
	restart context.CancelFunc // 让循环以新的设置重新开始
	status  Status
}

// Status 是智能体当前的状态。
type Status struct {
	// Ready 为 false 时没有定时检查，因为还没有填写密钥。
	Ready bool
	// Last 是最近一次检查，End 为零值表示正在进行。没有检查过时 Start 为零值。
	Last agent.Round
	// Next 是下一次定时检查的时间。
	Next time.Time

	loopStart time.Time
	failing   bool
}

// New 创建 Service。
func New(cfg config.Config, configPath string, logger *log.Logger) (*Service, error) {
	parts, err := Build(cfg, logger)
	if err != nil {
		return nil, err
	}
	return &Service{configPath: configPath, log: logger, wake: make(chan string, 1), parts: parts, restart: func() {}}, nil
}

// Parts 返回按当前设置组装的组件。
func (s *Service) Parts() *Parts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parts
}

// Status 返回当前状态。
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	if st.Ready {
		interval := time.Duration(s.parts.Config.Agent.IntervalMinutes) * time.Minute
		st.Next = st.loopStart.Add((time.Since(st.loopStart)/interval + 1) * interval)
	}
	return st
}

// Run 运行智能体，直到 ctx 结束。没有填写密钥时等待，填写后自动开始。
func (s *Service) Run(ctx context.Context) {
	if err := s.Parts().Responder.RestoreFirewall(ctx); err != nil {
		s.log.Printf("恢复防火墙规则失败：%v", err)
	}
	var sweeper sync.WaitGroup
	sweeper.Go(func() { s.sweep(ctx) })
	defer sweeper.Wait()
	for ctx.Err() == nil {
		s.runOnce(ctx)
	}
}

// runOnce 按当前设置运行循环，直到设置改变或 ctx 结束。
func (s *Service) runOnce(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	parts := s.parts
	s.restart = cancel
	s.mu.Unlock()

	a, err := parts.Agent()
	s.mu.Lock()
	s.status.Ready, s.status.loopStart = err == nil, time.Now()
	s.mu.Unlock()
	if err != nil {
		s.log.Printf("没有开始检查：%v", err)
		<-ctx.Done()
		return
	}
	if len(parts.Config.Agent.SiteDirs) == 0 {
		s.log.Print("提醒：没有填写网站目录，不会检查网站文件")
	}
	a.Report = func(r agent.Round) { s.report(parts, r) }
	a.Loop(ctx, time.Duration(parts.Config.Agent.IntervalMinutes)*time.Minute, s.wake)
}

// report 更新状态。连续失败时只在第一次发送通知，避免每小时重复打扰。
func (s *Service) report(parts *Parts, r agent.Round) {
	s.mu.Lock()
	s.status.Last = r
	first := false
	if !r.End.IsZero() {
		first = r.Err != nil && !s.status.failing
		s.status.failing = r.Err != nil
	}
	s.mu.Unlock()
	if first {
		parts.send("orange", "检查失败", r.Err.Error()+"\n恢复之前不再重复提醒。")
	}
}

// sweep 每分钟解除一次到期的封禁。
func (s *Service) sweep(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		s.Parts().Expire(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Expire 解除到期的封禁，结果写入日志。
func (p *Parts) Expire(ctx context.Context) {
	list, err := p.Responder.Expire(ctx, time.Now())
	if err != nil {
		p.log.Print(err)
	}
	for _, a := range list {
		p.log.Printf("对 %s 的封禁已到期解除", a.Target())
	}
}

// CheckNow 让智能体立即检查一次。正在检查时，会在结束后再检查一次。
func (s *Service) CheckNow() error {
	if !s.Status().Ready {
		return llm.ErrNotConfigured
	}
	select {
	case s.wake <- "维护者手动检查":
		return nil
	default:
		return errors.New("已经安排了一次检查，请稍等")
	}
}
