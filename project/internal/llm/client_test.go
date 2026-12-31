package llm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/config"
)

const (
	testKey = "sk-test-secret"
	okBody  = `{"choices":[{"message":{"role":"assistant","content":"你好","reasoning_content":"想一想"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":34}}`
)

var hello = []Message{{Role: RoleUser, Content: "你好"}}

func validConfig(baseURL string) config.LLM {
	return config.LLM{BaseURL: baseURL, APIKey: testKey, Model: "deepseek-flash", ReasoningEffort: "high", TimeoutSeconds: 10}
}

// newTestClient 启动本机假接口，返回客户端和请求计数。
func newTestClient(t *testing.T, handler http.HandlerFunc) (*Client, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(validConfig(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	c.backoff = time.Millisecond
	return c, &calls
}

func TestChatSendsOpenAIFormat(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/chat/completions" {
			t.Errorf("请求地址有误：%s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testKey {
			t.Errorf("Authorization = %q", got)
		}
		var got, want any
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		json.Unmarshal([]byte(`{"model":"deepseek-flash","messages":[{"role":"user","content":"你好"}],"reasoning_effort":"high"}`), &want)
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("请求内容\n got %s\nwant %s", gotJSON, wantJSON)
		}
		io.WriteString(w, okBody)
	})
	got, err := c.Chat(context.Background(), hello, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := Reply{
		Message:      Message{Role: RoleAssistant, Content: "你好", ReasoningContent: "想一想"},
		PromptTokens: 12, CompletionTokens: 34,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestChatRetriesTemporaryErrors(t *testing.T) {
	var n atomic.Int32
	c, calls := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		// 重试时必须重新发送完整的请求内容。
		if body, _ := io.ReadAll(r.Body); !strings.Contains(string(body), "你好") {
			t.Errorf("请求内容不完整：%s", body)
		}
		switch n.Add(1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			io.WriteString(w, `{"choices":[{"message":{"content":null},"finish_reason":"insufficient_system_resource"}]}`)
		default:
			io.WriteString(w, okBody)
		}
	})
	if _, err := c.Chat(context.Background(), hello, nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Errorf("请求了 %d 次，应为 3 次", calls.Load())
	}
}

func TestChatStopsAfterMaxAttempts(t *testing.T) {
	c, calls := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if _, err := c.Chat(context.Background(), hello, nil); err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("got %v", err)
	}
	if calls.Load() != maxAttempts {
		t.Errorf("请求了 %d 次，应为 %d 次", calls.Load(), maxAttempts)
	}
}

func TestChatDoesNotWaitPastDeadline(t *testing.T) {
	c, calls := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	start := time.Now()
	if _, err := c.Chat(context.Background(), hello, nil); err == nil {
		t.Error("应当报错")
	}
	if calls.Load() != 1 || time.Since(start) > 5*time.Second {
		t.Errorf("请求了 %d 次，用时 %v，应当立即返回", calls.Load(), time.Since(start))
	}
}

func TestChatPermanentErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"密钥无效":   {401, `{"error":{"message":"bad key ` + testKey + `"}}`, "api_key"},
		"余额不足":   {402, ``, "余额不足"},
		"参数有误":   {422, `{"error":{"message":"unknown model"}}`, "unknown model"},
		"重定向":    {307, ``, "307"},
		"回复截断":   {200, `{"choices":[{"message":{"content":"半句"},"finish_reason":"length"}]}`, "截断"},
		"内容拦截":   {200, `{"choices":[{"message":{"content":""},"finish_reason":"content_filter"}]}`, "拦截"},
		"空白内容":   {200, `{"choices":[{"message":{"content":"   "},"finish_reason":"stop"}]}`, "空内容"},
		"没有回复":   {200, `{"choices":[]}`, "没有返回"},
		"不是JSON": {200, `<html>`, "无法解析"},
	} {
		t.Run(name, func(t *testing.T) {
			c, calls := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 307 {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			got, err := c.Chat(context.Background(), hello, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误为 %v，应包含 %q", err, tc.want)
			}
			if strings.Contains(err.Error(), testKey) {
				t.Errorf("错误信息泄露了密钥：%v", err)
			}
			if !reflect.DeepEqual(got, Reply{}) {
				t.Errorf("出错时不应返回内容：%+v", got)
			}
			if calls.Load() != 1 {
				t.Errorf("请求了 %d 次，不应重试", calls.Load())
			}
		})
	}
}

func TestChatTimeoutAndCancel(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	c.timeout = 50 * time.Millisecond
	if _, err := c.Chat(context.Background(), hello, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("超时：got %v", err)
	}

	c.timeout = 10 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := c.Chat(ctx, hello, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("取消：got %v", err)
	}
}

func TestNewChecksConfig(t *testing.T) {
	noKey := validConfig("https://api.deepseek.com")
	noKey.APIKey = "  "
	if _, err := New(noKey); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("got %v, want ErrNotConfigured", err)
	}

	for base, want := range map[string]string{
		"https://api.deepseek.com":     "https://api.deepseek.com/chat/completions",
		"https://example.com/v1/":      "https://example.com/v1/chat/completions",
		"http://localhost:11434/v1":    "http://localhost:11434/v1/chat/completions",
		"http://[::1]:8000/v1":         "http://[::1]:8000/v1/chat/completions",
		"http://api.deepseek.com":      "",
		"http://localhost.example.com": "",
		"api.deepseek.com":             "",
		"file:///etc/passwd":           "",
		"":                             "",
	} {
		c, err := New(validConfig(base))
		if want == "" {
			if err == nil {
				t.Errorf("%q 应当被拒绝", base)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", base, err)
		} else if c.endpoint != want {
			t.Errorf("%q: got %s, want %s", base, c.endpoint, want)
		}
	}
}

// 工具调用后的下一次请求，必须原样带回思考内容、调用编号和工具结果。
func TestChatToolCallRoundTrip(t *testing.T) {
	tools := []Tool{{Type: "function", Function: ToolFunction{
		Name: "list_processes", Description: "列出进程", Parameters: json.RawMessage(`{"type":"object","properties":{}}`),
	}}}
	var second map[string]any
	c, calls := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if len(body["messages"].([]any)) > 1 {
			second = body
			io.WriteString(w, okBody)
			return
		}
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":null,"reasoning_content":"先看进程","tool_calls":[{"id":"call_1","type":"function","function":{"name":"list_processes","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	})
	first, err := c.Chat(context.Background(), hello, tools)
	if err != nil {
		t.Fatal(err)
	}
	history := append(hello[:1:1], first.Message, Message{Role: RoleTool, ToolCallID: first.Message.ToolCalls[0].ID, Content: "[]"})
	if _, err := c.Chat(context.Background(), history, tools); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("请求了 %d 次，应为 2 次", calls.Load())
	}
	got, _ := json.Marshal(second)
	want := `{"messages":[{"content":"你好","role":"user"},` +
		`{"content":"","reasoning_content":"先看进程","role":"assistant","tool_calls":[{"function":{"arguments":"{}","name":"list_processes"},"id":"call_1","type":"function"}]},` +
		`{"content":"[]","role":"tool","tool_call_id":"call_1"}],"model":"deepseek-flash","reasoning_effort":"high",` +
		`"tools":[{"function":{"description":"列出进程","name":"list_processes","parameters":{"properties":{},"type":"object"}},"type":"function"}]}`
	if string(got) != want {
		t.Errorf("第二次请求\n got %s\nwant %s", got, want)
	}
}
