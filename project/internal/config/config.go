// Package config 读取配置文件。
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

// Config 是配置文件的内容。
type Config struct {
	LLM     LLM     `json:"llm"`
	Agent   Agent   `json:"agent"`
	Monitor Monitor `json:"monitor"`
	Console Console `json:"console"`
	Feishu  Feishu  `json:"feishu"`
}

// LLM 是大模型接口的配置，接口需兼容 OpenAI Chat Completions 格式。
type LLM struct {
	BaseURL string `json:"base_url"`
	// APIKey 是密钥，不得写入日志或错误信息。留空表示不使用大模型。
	APIKey string `json:"api_key"`
	Model  string `json:"model"`
	// ReasoningEffort 是思考强度，留空则由服务端决定。
	ReasoningEffort string `json:"reasoning_effort"`
	// TimeoutSeconds 是一次调用的总时限，包含重试。
	TimeoutSeconds int `json:"timeout_seconds"`
}

// Agent 是主控智能体的配置。
type Agent struct {
	// IntervalMinutes 是两次定时检查的间隔。
	IntervalMinutes int `json:"interval_minutes"`
	// SiteDirs 是网站目录，必须是绝对路径。只在这些目录中查找新脚本和敏感文件。
	SiteDirs []string `json:"site_dirs"`
	// AccessLogs 是网站访问日志的文件或目录，必须是绝对路径。留空则尝试常见位置。
	AccessLogs []string `json:"access_logs"`
	// AutoRepair 是允许自动执行的处置种类。没有列出的种类，以及证据不足的处置，都等待人工确认。
	AutoRepair []string `json:"auto_repair"`
	// TrustedIPs 是不会封禁的 IP 或网段，例如 CDN 节点和办公室出口。
	TrustedIPs []string `json:"trusted_ips"`
	// DataDir 存放报警记录、处置记录和隔离的文件。
	DataDir string `json:"data_dir"`
}

// Monitor 是常驻监控的配置。网站目录和数据目录使用 Agent 中的设置。
type Monitor struct {
	// LearningDays 是首次运行后的学习天数，期间把没见过的普通行为记为正常。
	LearningDays int `json:"learning_days"`
	// IgnoreDirs 是不监控的目录，必须是绝对路径。
	IgnoreDirs []string `json:"ignore_dirs"`
	// WebProcesses 是没有自动识别出来的网站程序名。
	WebProcesses []string `json:"web_processes"`
}

// Console 是控制台的配置。控制台只能在本机访问。
type Console struct {
	// Port 是控制台的端口，0 表示不启动。
	Port int `json:"port"`
}

// Feishu 是飞书自定义机器人的配置。知道地址的人都能发消息，所以两项都按密钥处理。
type Feishu struct {
	// Webhook 是机器人的地址，留空表示不发送。
	Webhook string `json:"webhook"`
	// Secret 是签名密钥，机器人没有开启签名校验时留空。
	Secret string `json:"secret"`
}

// Default 返回默认配置。能撤销的处置默认可以自动执行，结束进程无法撤销，默认需要确认。
func Default() Config {
	return Config{
		LLM: LLM{
			BaseURL:         "https://api.deepseek.com",
			Model:           "deepseek-flash",
			ReasoningEffort: "high",
			TimeoutSeconds:  180,
		},
		Agent: Agent{
			IntervalMinutes: 60, SiteDirs: []string{}, AccessLogs: []string{}, TrustedIPs: []string{}, DataDir: "data",
			AutoRepair: []string{respond.QuarantineFile, respond.BlockIP, respond.ClosePort, respond.DisableAutostart},
		},
		Monitor: Monitor{LearningDays: 7, IgnoreDirs: []string{}, WebProcesses: []string{}},
		Console: Console{Port: 8765},
	}
}

// Load 读取配置文件，没有写出的字段使用默认值。
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("读取配置文件失败：%w", err)
	}
	// Windows 上的部分编辑器会在 UTF-8 文件开头写入 BOM。
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))

	cfg := Default()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields() // 字段名写错时直接报错，避免悄悄用了默认值
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("配置文件 %s 格式有误：%w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("配置文件 %s 格式有误：末尾有多余内容", path)
	}
	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("配置文件 %s 有误：%w", path, err)
	}
	return cfg, nil
}

// Save 检查并保存配置。先写临时文件再改名，避免中途断电丢失配置。
func Save(path string, cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false) // 保持地址中的 & 可读
	if err := enc.Encode(cfg); err != nil {
		return fmt.Errorf("保存配置失败：%w", err)
	}
	temp := path + ".tmp"
	if err := os.WriteFile(temp, data.Bytes(), 0o600); err != nil {
		return fmt.Errorf("保存配置失败：%w", err)
	}
	if err := os.Rename(temp, path); err != nil {
		return fmt.Errorf("保存配置失败：%w", err)
	}
	return nil
}

func (c Config) validate() error {
	if c.Console.Port < 0 || c.Console.Port > 65535 {
		return errors.New("console.port 必须在 0 到 65535 之间")
	}
	return errors.Join(c.Agent.validate(), c.Monitor.validate())
}

func (a Agent) validate() error {
	if a.IntervalMinutes < 1 {
		return errors.New("agent.interval_minutes 不能小于 1")
	}
	if a.DataDir == "" {
		return errors.New("agent.data_dir 不能为空")
	}
	for _, kind := range a.AutoRepair {
		if !slices.Contains(respond.Kinds, kind) {
			return fmt.Errorf("agent.auto_repair 中的 %q 不是可以使用的处置，可用的有 %s", kind, strings.Join(respond.Kinds, "、"))
		}
	}
	_, err := a.TrustedPrefixes()
	return errors.Join(err, absolute("agent.site_dirs", a.SiteDirs), absolute("agent.access_logs", a.AccessLogs))
}

// TrustedPrefixes 把 TrustedIPs 转成网段。
func (a Agent) TrustedPrefixes() ([]netip.Prefix, error) {
	var list []netip.Prefix
	for _, s := range a.TrustedIPs {
		if ip, err := netip.ParseAddr(s); err == nil {
			ip = ip.Unmap()
			list = append(list, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("agent.trusted_ips 中的 %q 不是 IP 或网段", s)
		}
		list = append(list, prefix)
	}
	return list, nil
}

func absolute(field string, paths []string) error {
	for _, path := range paths {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("%s 中的 %q 不是绝对路径", field, path)
		}
	}
	return nil
}

func (m Monitor) validate() error {
	if m.LearningDays < 0 {
		return errors.New("monitor.learning_days 不能小于 0")
	}
	return absolute("monitor.ignore_dirs", m.IgnoreDirs)
}
