package investigate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeLog(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAccessLogCombined(t *testing.T) {
	now := time.Now()
	line := func(ip string, at time.Time, url string, status int) string {
		return fmt.Sprintf("%s - - [%s] \"GET %s HTTP/1.1\" %d 12 \"-\" \"Mozilla\"\n", ip, at.Format("02/Jan/2006:15:04:05 -0700"), url, status)
	}
	path := writeLog(t, "access.log",
		line("203.0.113.9", now.Add(-48*time.Hour), "/old?id=1%20union%20select%201", 200)+
			line("203.0.113.9", now, "/a?id=1%2520union%2520select%25201&token=abc", 200)+
			line("203.0.113.9", now, "/missing", 404)+
			line("198.51.100.7", now, "/uploads/a.php?password=abc", 200)+
			line("198.51.100.7", now, "/index.html", 200)+
			"不是日志\n")
	r, err := AccessLog(t.Context(), []string{path}, AccessQuery{Since: now.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	want := []Visitor{{"198.51.100.7", 2, 0, 1, 1}, {"203.0.113.9", 2, 1, 1, 0}}
	if r.Total != 4 || r.Unparsed != 1 || !slices.Equal(r.Visitors, want) {
		t.Errorf("汇总有误：%+v", r)
	}
	if len(r.Requests) != 2 || r.Requests[0].Signs[0] != "SQL 注入" || strings.Contains(fmt.Sprint(r.Requests), "abc") {
		t.Errorf("只应包含可疑请求，并隐藏敏感参数：%+v", r.Requests)
	}

	r, err = AccessLog(t.Context(), []string{path}, AccessQuery{Since: now.Add(-time.Hour), IP: "198.51.100.7", Path: "/index"})
	if err != nil || len(r.Requests) != 1 || r.Requests[0].URL != "/index.html" {
		t.Errorf("按条件查询有误：%+v，%v", r, err)
	}
}

func TestAccessLogIIS(t *testing.T) {
	now := time.Now().UTC()
	path := writeLog(t, "u_ex.log", "#Software: IIS\n#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status\n"+
		now.Format(time.DateTime)+" POST /upload/x.aspx cmd=whoami 203.0.113.9 200\n"+
		now.Format(time.DateTime)+" GET / - 203.0.113.9 200\n")
	r, err := AccessLog(t.Context(), []string{path}, AccessQuery{Since: now.Add(-time.Hour)})
	if err != nil || r.Total != 2 || r.Unparsed != 0 || len(r.Requests) != 1 || r.Requests[0].URL != "/upload/x.aspx?cmd=whoami" {
		t.Errorf("got %+v，%v", r, err)
	}
}

func TestSignsIgnoreNormalRequests(t *testing.T) {
	for _, url := range []string{
		"/", "/news?id=5", "/search?q=select+a+union+member", "/static/app.js?v=1.2", "/uploads/photo.jpg", "/docs/system-design",
	} {
		if got := signs(url); len(got) > 0 {
			t.Errorf("%s 被误判为 %v", url, got)
		}
	}
	for url, want := range map[string]string{
		"/x?f=..%2f..%2fetc/passwd": "路径穿越", "/.env": "探测敏感文件", "/shell.php": "探测后门",
		"/i?x=%24%7Bjndi:ldap://a%7D": "命令执行", "/i?a=php://input": "执行请求中的代码",
	} {
		if got := signs(url); !slices.Contains(got, want) {
			t.Errorf("%s: got %v, want %s", url, got, want)
		}
	}
}

// Uvicorn 不记录时间，不能当作最近的请求，也不能整份忽略。
func TestAccessLogUvicorn(t *testing.T) {
	path := writeLog(t, "web.log", "INFO:     Uvicorn running on http://0.0.0.0:80 (Press CTRL+C to quit)\n"+
		"INFO:     203.0.113.9:10094 - \"GET /.env HTTP/1.1\" 404 Not Found\n"+
		"INFO:     [2001:db8::9]:10094 - \"GET / HTTP/1.1\" 200 OK\n")
	r, err := AccessLog(t.Context(), []string{path}, AccessQuery{Since: time.Now().Add(-time.Hour)})
	if err != nil || r.Total != 2 || r.Untimed != 2 || r.Unparsed != 1 || len(r.Requests) != 1 || r.Requests[0].IP != "203.0.113.9" {
		t.Errorf("got %+v，%v", r, err)
	}
}
