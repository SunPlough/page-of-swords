package service

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/config"
)

const secret = "test-secret-key"

// newService 创建使用假模型的 Service。假模型不调用工具，检查会失败，但足以验证循环。
func newService(t *testing.T) (s *Service, requests chan string) {
	t.Helper()
	requests = make(chan string, 10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Header.Get("Authorization")
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"正常"},"finish_reason":"stop"}]}`)
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	cfg := config.Default()
	cfg.LLM.BaseURL, cfg.Agent.DataDir = server.URL, filepath.Join(dir, "data")
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, path, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return s, requests
}

func start(t *testing.T, s *Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func receive(t *testing.T, requests chan string) string {
	t.Helper()
	select {
	case got := <-requests:
		return got
	case <-time.After(10 * time.Second):
		t.Fatal("没有开始检查")
		return ""
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待超时：%s", what)
}

func TestFillingKeyStartsChecking(t *testing.T) {
	s, requests := newService(t)
	start(t, s)
	if s.Status().Ready || s.CheckNow() == nil {
		t.Error("没有密钥时不应开始检查")
	}
	key := " " + secret + "\n"
	change := Change{Options: s.Settings().Options, APIKey: &key}
	if err := s.Change(change); err != nil {
		t.Fatal(err)
	}
	if got := receive(t, requests); got != "Bearer "+secret {
		t.Errorf("密钥有误，长度 %d", len(got))
	}
	waitFor(t, "检查结束", func() bool { return !s.Status().Last.End.IsZero() })
	if st := s.Status(); !st.Ready || st.Last.Err == nil || !st.Next.After(time.Now()) {
		t.Errorf("状态有误：%+v", st)
	}
	if err := s.CheckNow(); err != nil {
		t.Fatal(err)
	}
	receive(t, requests)
	waitFor(t, "手动检查", func() bool { return s.Status().Last.Trigger == "维护者手动检查" })
}

func TestSettingsHideSecrets(t *testing.T) {
	s, _ := newService(t)
	key, webhook := secret, "https://open.feishu.cn/open-apis/bot/v2/hook/"+secret
	change := Change{Options: s.Settings().Options, APIKey: &key, FeishuWebhook: &webhook, FeishuSecret: &key}
	if err := s.Change(change); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(s.Settings())
	if strings.Contains(string(data), secret) || !strings.Contains(string(data), `"feishu_set":true`) {
		t.Errorf("设置中不应出现密钥：%s", data)
	}

	change.APIKey, change.FeishuWebhook, change.FeishuSecret = nil, nil, nil
	change.IntervalMinutes = 30
	if err := s.Change(change); err != nil {
		t.Fatal(err)
	}
	if got := s.Parts().Config; got.LLM.APIKey != secret || got.Feishu.Webhook != webhook || got.Agent.IntervalMinutes != 30 {
		t.Error("没有填写的密钥应保持不变")
	}
}

func TestChangeRejectsBadSettings(t *testing.T) {
	s, _ := newService(t)
	before, _ := os.ReadFile(s.configPath)
	webhook := "https://example.com/hook"
	for name, edit := range map[string]func(*Change){
		"不存在的目录": func(c *Change) { c.SiteDirs = []string{filepath.Join(t.TempDir(), "none")} },
		"检查间隔":   func(c *Change) { c.IntervalMinutes = 0 },
		"飞书地址":   func(c *Change) { c.FeishuWebhook = &webhook },
		"未知的处置":  func(c *Change) { c.AutoRepair = []string{"run_shell"} },
		"网站目录包含数据目录": func(c *Change) {
			c.SiteDirs = []string{filepath.Dir(s.configPath)}
		},
	} {
		c := Change{Options: s.Settings().Options}
		edit(&c)
		if err := s.Change(c); err == nil {
			t.Errorf("%s有误时应拒绝", name)
		}
	}
	if after, _ := os.ReadFile(s.configPath); string(after) != string(before) {
		t.Error("被拒绝的修改不应写入配置文件")
	}
}
