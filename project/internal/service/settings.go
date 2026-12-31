package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/config"
)

// ShownAlerts 是控制台显示的报警条数。
const ShownAlerts = 20

// Options 是可以在控制台修改的设置，其余设置只能在配置文件中修改。
type Options struct {
	Model           string   `json:"model"`
	IntervalMinutes int      `json:"interval_minutes"`
	SiteDirs        []string `json:"site_dirs"`
	AccessLogs      []string `json:"access_logs"`
	AutoRepair      []string `json:"auto_repair"`
	TrustedIPs      []string `json:"trusted_ips"`
}

// Settings 是显示在控制台中的设置。密钥只说明是否填写，不提供内容。
type Settings struct {
	Options
	APIKeySet       bool `json:"api_key_set"`
	FeishuSet       bool `json:"feishu_set"`
	FeishuSecretSet bool `json:"feishu_secret_set"`
}

// Change 是对设置的修改。密钥为空指针表示不修改，为空字符串表示清除。
type Change struct {
	Options
	APIKey        *string `json:"api_key"`
	FeishuWebhook *string `json:"feishu_webhook"`
	FeishuSecret  *string `json:"feishu_secret"`
}

// Settings 返回当前的设置。
func (s *Service) Settings() Settings {
	cfg := s.Parts().Config
	a := cfg.Agent
	return Settings{
		Options:   Options{cfg.LLM.Model, a.IntervalMinutes, a.SiteDirs, a.AccessLogs, a.AutoRepair, a.TrustedIPs},
		APIKeySet: cfg.LLM.APIKey != "", FeishuSet: cfg.Feishu.Webhook != "", FeishuSecretSet: cfg.Feishu.Secret != "",
	}
}

// Change 检查并保存设置，然后用新设置重新开始循环。
func (s *Service) Change(c Change) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, err := config.Load(s.configPath) // 以文件为准，保留维护者手动修改的内容
	if errors.Is(err, fs.ErrNotExist) {
		cfg, err = config.Default(), nil
	}
	if err != nil {
		return err
	}
	for _, path := range append(append([]string{}, c.SiteDirs...), c.AccessLogs...) {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("找不到 %s，请检查路径", path)
		}
	}
	cfg.LLM.Model = c.Model
	cfg.Agent.IntervalMinutes = c.IntervalMinutes
	cfg.Agent.SiteDirs, cfg.Agent.AccessLogs = list(c.SiteDirs), list(c.AccessLogs)
	cfg.Agent.AutoRepair, cfg.Agent.TrustedIPs = list(c.AutoRepair), list(c.TrustedIPs)
	set := func(field, value *string) {
		if value != nil {
			*field = strings.TrimSpace(*value) // 复制时容易带上空格
		}
	}
	set(&cfg.LLM.APIKey, c.APIKey)
	set(&cfg.Feishu.Webhook, c.FeishuWebhook)
	set(&cfg.Feishu.Secret, c.FeishuSecret)

	parts, err := Build(cfg, s.log)
	if err != nil {
		return err
	}
	if err := config.Save(s.configPath, cfg); err != nil {
		return err
	}
	s.parts = parts
	s.restart()
	return nil
}

// list 保证空列表在配置文件中写成 [] 而不是 null。
func list(items []string) []string { return append([]string{}, items...) }

var errNoFeishu = errors.New("还没有填写飞书机器人地址，请先在设置中填写")

// TestFeishu 发送一条测试消息。
func (s *Service) TestFeishu(ctx context.Context) error {
	bot := s.Parts().Bot
	if bot == nil {
		return errNoFeishu
	}
	return bot.Send(ctx, "blue", "测试消息", "收到这条消息，说明飞书机器人已经接通。")
}

// SendAlert 把一条已有的报警发送到飞书，用于绑定飞书之前的报警。报警没有编号，用时间区分。
func (s *Service) SendAlert(ctx context.Context, at time.Time) error {
	parts := s.Parts()
	if parts.Bot == nil {
		return errNoFeishu
	}
	alerts, err := parts.Alerts.Recent(ShownAlerts)
	if err != nil {
		return err
	}
	for _, a := range alerts {
		if a.Time.Equal(at) {
			color, title, body := alertCard(a)
			return parts.Bot.Send(ctx, color, title, body)
		}
	}
	return errors.New("没有找到这条报警")
}
