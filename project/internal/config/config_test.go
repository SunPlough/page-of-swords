package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadKeepsDefaultsForMissingFields(t *testing.T) {
	got, err := Load(write(t, "\xef\xbb\xbf"+`{"llm":{"api_key":"k","model":"other"}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.LLM.APIKey = "k"
	want.LLM.Model = "other"
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestExampleMatchesDefaults(t *testing.T) {
	got, err := Load("../../config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, Default()) {
		t.Errorf("示例配置与默认值不一致：%+v", got)
	}
}

func TestLoadRejectsBadInput(t *testing.T) {
	for name, content := range map[string]string{
		"字段名写错": `{"llm":{"apikey":"sk-secret"}}`,
		"缺少逗号":  `{"llm":{"api_key":"sk-secret" "model":"m"}}`,
		"类型错误":  `{"llm":{"api_key":"sk-secret","timeout_seconds":"60"}}`,
		"多余内容":  `{"llm":{"api_key":"sk-secret"}} {}`,
		"空文件":   ``,
		"间隔太短":  `{"agent":{"interval_minutes":0}}`,
		"相对路径":  `{"agent":{"site_dirs":["www"]}}`,
		"学习天数":  `{"monitor":{"learning_days":-1}}`,
		"排除目录":  `{"monitor":{"ignore_dirs":["cache"]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, content))
			if err == nil {
				t.Fatal("应当报错")
			}
			if strings.Contains(err.Error(), "sk-secret") {
				t.Errorf("错误信息泄露了密钥：%v", err)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "none.json"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got %v, want fs.ErrNotExist", err)
	}
}

func TestSaveRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Default()
	cfg.LLM.APIKey, cfg.Agent.TrustedIPs = "test-key", []string{"203.0.113.9", "198.51.100.0/24"}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(path); err != nil || !reflect.DeepEqual(got, cfg) {
		t.Errorf("got %+v，%v", got, err)
	}

	for name, change := range map[string]func(*Config){
		"间隔":   func(c *Config) { c.Agent.IntervalMinutes = 0 },
		"相对路径": func(c *Config) { c.Agent.AccessLogs = []string{"access.log"} },
		"未知处置": func(c *Config) { c.Agent.AutoRepair = []string{"run_shell"} },
		"信任地址": func(c *Config) { c.Agent.TrustedIPs = []string{"office"} },
		"端口":   func(c *Config) { c.Console.Port = 70000 },
	} {
		bad := Default()
		change(&bad)
		if err := Save(path, bad); err == nil {
			t.Errorf("%s有误时应拒绝保存", name)
		}
	}
	if got, _ := Load(path); got.LLM.APIKey != "test-key" {
		t.Error("保存失败时不应影响原来的配置")
	}
}
