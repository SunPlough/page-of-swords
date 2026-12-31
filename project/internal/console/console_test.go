package console

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SunPlough/page-of-swords/project/internal/config"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
	"github.com/SunPlough/page-of-swords/project/internal/service"
)

const token = "test-token"

func setup(t *testing.T) (http.Handler, *service.Service, string) {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	site := filepath.Join(dir, "site")
	os.Mkdir(site, 0o755)
	cfg := config.Default()
	cfg.LLM.APIKey = "test-api-key"
	cfg.Agent.DataDir, cfg.Agent.SiteDirs = filepath.Join(dir, "data"), []string{site}
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(cfg, path, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return handler(svc, token), svc, site
}

func request(h http.Handler, method, url, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:8765"+url, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: cookieName, Value: token})
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAccessControl(t *testing.T) {
	h, _, _ := setup(t)
	noCookie := func(r *http.Request) { r.Header.Del("Cookie") }
	for name, tc := range map[string]struct {
		method, url string
		edit        func(*http.Request)
		want        int
	}{
		"已登录":       {"GET", "/api/state", nil, 200},
		"SSH 隧道":    {"GET", "/api/state", func(r *http.Request) { r.Host = "localhost:9000" }, 200},
		"没有登录":      {"GET", "/api/state", noCookie, 401},
		"没有登录时的页面":  {"GET", "/", noCookie, 401},
		"令牌错误":      {"GET", "/login?token=wrong", noCookie, 401},
		"令牌正确":      {"GET", "/login?token=" + token, noCookie, 303},
		"域名指向本机":    {"GET", "/api/state", func(r *http.Request) { r.Host = "evil.example:8765" }, 403},
		"来自其他网站的请求": {"POST", "/api/check", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
		"来源不一致":     {"POST", "/api/check", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }, 403},
	} {
		if w := request(h, tc.method, tc.url, "", tc.edit); w.Code != tc.want {
			t.Errorf("%s: 状态码 %d，应为 %d：%s", name, w.Code, tc.want, w.Body)
		} else if w.Header().Get("Content-Security-Policy") == "" && tc.want != 403 {
			t.Errorf("%s: 缺少安全响应头", name)
		}
	}
	cookie := request(h, "GET", "/login?token="+token, "", noCookie).Header().Get("Set-Cookie")
	if !strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "SameSite=Strict") {
		t.Errorf("Cookie 有误：%s", cookie)
	}
}

func TestDecideFromConsole(t *testing.T) {
	h, svc, site := setup(t)
	shell := filepath.Join(site, "a.php")
	if err := os.WriteFile(shell, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	responder := svc.Parts().Responder
	a, err := responder.Prepare(t.Context(), respond.Request{Kind: respond.QuarantineFile, Target: shell, Reason: "<script>alert(1)</script>"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := responder.Submit(a); err != nil {
		t.Fatal(err)
	}
	if w := request(h, "GET", "/api/state", "", nil); !strings.Contains(w.Body.String(), `"status":"pending"`) {
		t.Errorf("没有显示等待确认的处置：%s", w.Body)
	}
	if w := request(h, "POST", "/api/actions/1/approve", "", nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if _, err := os.Stat(shell); err == nil {
		t.Error("文件没有被隔离")
	}
	if w := request(h, "POST", "/api/actions/1/approve", "", nil); w.Code != 400 || !strings.Contains(w.Body.String(), "已执行") {
		t.Errorf("重复执行应报错：%s", w.Body)
	}
	if w := request(h, "POST", "/api/actions/1/undo", "", nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if _, err := os.Stat(shell); err != nil {
		t.Error("文件没有恢复")
	}
	if saved, _ := responder.Action(1); saved.DecidedBy != operator {
		t.Errorf("批准人为 %q", saved.DecidedBy)
	}
}

func TestSettingsAPI(t *testing.T) {
	h, svc, _ := setup(t)
	w := request(h, "GET", "/api/settings", "", nil)
	if strings.Contains(w.Body.String(), "test-api-key") || !strings.Contains(w.Body.String(), `"api_key_set":true`) {
		t.Errorf("不应返回密钥：%s", w.Body)
	}
	body := `{"model":"deepseek-flash","interval_minutes":15,"site_dirs":[],"access_logs":[],"auto_repair":["block_ip"],"trusted_ips":["203.0.113.9"]}`
	if w := request(h, "PUT", "/api/settings", body, nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if got := svc.Parts().Config; got.Agent.IntervalMinutes != 15 || got.LLM.APIKey != "test-api-key" {
		t.Errorf("设置没有生效：%+v", got.Agent)
	}
	if w := request(h, "PUT", "/api/settings", `{"data_dir":"/"}`, nil); w.Code != 400 {
		t.Error("不能修改没有开放的设置")
	}
}

func TestSendAlertNeedsFeishu(t *testing.T) {
	h, _, _ := setup(t)
	if w := request(h, "POST", "/api/feishu/alert", `{"time":"2026-12-31T17:13:40+08:00"}`, nil); w.Code != 400 || !strings.Contains(w.Body.String(), "飞书") {
		t.Errorf("没有绑定飞书时应说明原因：%s", w.Body)
	}
}
