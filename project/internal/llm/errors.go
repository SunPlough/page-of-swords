package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ErrNotConfigured 表示没有填写 API Key，大模型功能不可用。
var ErrNotConfigured = errors.New("尚未配置大模型：请在配置文件中填写 llm.api_key")

// temporaryError 表示稍后重试可能成功的错误。
type temporaryError struct {
	error
	retryAfter time.Duration
}

func (e *temporaryError) Unwrap() error { return e.error }

func networkError(ctx context.Context, err error) error {
	switch ctx.Err() {
	case nil:
		return &temporaryError{error: fmt.Errorf("连接大模型接口失败：%w", err)}
	case context.DeadlineExceeded:
		return fmt.Errorf("等待模型回复超时，可以调大 llm.timeout_seconds：%w", ctx.Err())
	default:
		return ctx.Err()
	}
}

func (c *Client) statusError(resp *http.Response, data []byte) error {
	var reason string
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		reason = "请求参数有误，请检查 llm.model 和 llm.reasoning_effort"
	case http.StatusUnauthorized, http.StatusForbidden:
		reason = "API Key 无效或没有权限，请检查 llm.api_key"
	case http.StatusPaymentRequired:
		reason = "账户余额不足"
	case http.StatusNotFound:
		reason = "接口不存在，请检查 llm.base_url 和 llm.model"
	case http.StatusTooManyRequests:
		reason = "请求过于频繁"
	default:
		reason = "接口返回异常"
	}
	err := fmt.Errorf("%s（HTTP %d）", reason, resp.StatusCode)

	var detail struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &detail) == nil && detail.Error.Message != "" {
		msg := []rune(strings.ReplaceAll(detail.Error.Message, c.apiKey, "***"))
		if len(msg) > 300 {
			msg = append(msg[:300], '…')
		}
		err = fmt.Errorf("%w：%s", err, string(msg))
	}

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return &temporaryError{error: err, retryAfter: time.Duration(seconds) * time.Second}
	}
	return err
}
