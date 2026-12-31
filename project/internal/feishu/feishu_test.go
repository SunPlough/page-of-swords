package feishu

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SunPlough/page-of-swords/project/internal/config"
)

const webhook = "https://open.feishu.cn/open-apis/bot/v2/hook/test-token"

func TestNewOnlyAcceptsFeishu(t *testing.T) {
	for _, bad := range []string{
		"", "http://open.feishu.cn/open-apis/bot/v2/hook/x", "https://example.com/open-apis/bot/v2/hook/test-token",
		"https://open.feishu.cn@example.com/open-apis/bot/v2/hook/test-token", "https://open.feishu.cn/other/test-token",
	} {
		_, err := New(config.Feishu{Webhook: bad})
		if err == nil {
			t.Errorf("%q 应当被拒绝", bad)
		} else if strings.Contains(err.Error(), "test-token") {
			t.Errorf("错误信息泄露了地址：%v", err)
		}
	}
	if _, err := New(config.Feishu{Webhook: webhook}); err != nil {
		t.Error(err)
	}
}

func send(t *testing.T, reply string) (sent map[string]any, err error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		io.WriteString(w, reply)
	}))
	defer server.Close()
	b := &Bot{server.URL + "/test-token", "test-secret", server.Client()}
	err = b.Send(t.Context(), "red", "发现后门", "<at id=all></at>"+strings.Repeat("长", 5000))
	return sent, err
}

func TestSend(t *testing.T) {
	sent, err := send(t, `{"code":0,"msg":"success"}`)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(sent)
	if sent["sign"] == "" || sent["timestamp"] == nil || !strings.Contains(string(data), "宝剑侍从：发现后门") {
		t.Errorf("消息有误：%.300s", data)
	}
	if strings.Contains(string(data), "lark_md") || len(data) > 20<<10 {
		t.Errorf("正文应为纯文本，且不超过 20 KB，实际 %d 字节", len(data))
	}
}

func TestSendExplainsFailure(t *testing.T) {
	if _, err := send(t, `{"code":19021,"msg":"sign match fail"}`); err == nil || !strings.Contains(err.Error(), "签名") {
		t.Errorf("got %v", err)
	}
	b := &Bot{"http://127.0.0.1:1/test-token", "", http.DefaultClient}
	if err := b.Send(t.Context(), "red", "a", "b"); err == nil || strings.Contains(err.Error(), "test-token") {
		t.Errorf("应报错且不泄露地址：%v", err)
	}
}

// 期望值由 openssl 按飞书文档的方法算出。
func TestSign(t *testing.T) {
	if got, want := sign(1700000000, "test-secret"), "mbm4Y4oluIPQ00qlBIhX8vAZ0EKv3nw0LuTb91jPL84="; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
