// Package llm 调用兼容 OpenAI Chat Completions 格式的大模型接口。
//
// 消息会发送给外部服务，调用方必须先去除敏感信息。
// 模型的回复可能受到日志等不可信内容影响，不能直接当作命令执行。
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/config"
)

const (
	maxAttempts      = 3
	maxResponseBytes = 8 << 20
)

// Client 是大模型客户端，可以并发使用。
type Client struct {
	endpoint string
	apiKey   string
	model    string
	effort   string
	timeout  time.Duration
	backoff  time.Duration
	http     *http.Client
}

// New 检查配置并创建客户端，不会发起网络请求。
func New(cfg config.LLM) (*Client, error) {
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, ErrNotConfigured
	}
	if cfg.Model == "" {
		return nil, errors.New("配置有误：llm.model 不能为空")
	}
	if cfg.TimeoutSeconds <= 0 {
		return nil, errors.New("配置有误：llm.timeout_seconds 必须大于 0")
	}
	endpoint, err := chatEndpoint(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	return &Client{
		endpoint: endpoint,
		apiKey:   apiKey,
		model:    cfg.Model,
		effort:   cfg.ReasoningEffort,
		timeout:  time.Duration(cfg.TimeoutSeconds) * time.Second,
		backoff:  time.Second,
		http: &http.Client{
			// 不跟随重定向，避免把消息内容转发到配置以外的地址。
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func chatEndpoint(baseURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Hostname() == "" {
		return "", errors.New("配置有误：llm.base_url 不是有效的网址")
	}
	// 明文 HTTP 会泄露密钥和消息，只允许用于本机上的模型服务。
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return "", errors.New("配置有误：llm.base_url 必须使用 https，只有本机地址可以使用 http")
	}
	return u.JoinPath("chat", "completions").String(), nil
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

// Chat 发送对话并等待完整回复，tools 可以为空。遇到限流、服务繁忙或网络错误时会自动重试。
// 回复被截断、拦截或为空时返回错误，不返回残缺内容。
func (c *Client) Chat(ctx context.Context, messages []Message, tools []Tool) (Reply, error) {
	body, err := json.Marshal(chatRequest{
		Model:           c.model,
		Messages:        messages,
		Tools:           tools,
		ReasoningEffort: c.effort,
	})
	if err != nil {
		return Reply{}, fmt.Errorf("生成请求失败：%w", err)
	}

	deadline := time.Now().Add(c.timeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	for attempt := 1; ; attempt++ {
		reply, err := c.send(ctx, body)
		var temp *temporaryError
		if err == nil || attempt == maxAttempts || !errors.As(err, &temp) {
			return reply, err
		}
		wait := max(c.backoff<<(attempt-1), temp.retryAfter)
		if time.Until(deadline) < wait {
			return Reply{}, err
		}
		select {
		case <-ctx.Done():
			return Reply{}, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (c *Client) send(ctx context.Context, body []byte) (Reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return Reply{}, fmt.Errorf("生成请求失败：%w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return Reply{}, networkError(ctx, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return Reply{}, networkError(ctx, err)
	}
	if resp.StatusCode != http.StatusOK {
		return Reply{}, c.statusError(resp, data)
	}
	return parseReply(data)
}
