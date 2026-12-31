// Package feishu 通过飞书自定义机器人发送通知。只能发送，不能接收消息。
package feishu

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/config"
)

const (
	timeout = 10 * time.Second
	// maxText 限制正文长度，飞书要求整个请求不超过 20 KB。
	maxText = 3000
)

// Bot 是一个自定义机器人。
type Bot struct {
	webhook, secret string
	client          *http.Client
}

// New 创建机器人。地址只能属于飞书，避免填错后把报警发到别处。
func New(cfg config.Feishu) (*Bot, error) {
	u, err := url.Parse(cfg.Webhook)
	if err != nil || u.Scheme != "https" || !slices.Contains([]string{"open.feishu.cn", "open.larksuite.com"}, u.Host) ||
		!strings.HasPrefix(u.Path, "/open-apis/bot/v2/hook/") { // 错误信息中不能带上地址，它相当于密钥
		return nil, errors.New("飞书机器人地址有误，应以 https://open.feishu.cn/open-apis/bot/v2/hook/ 开头")
	}
	return &Bot{cfg.Webhook, cfg.Secret, &http.Client{Timeout: timeout}}, nil
}

type text struct {
	Tag     string `json:"tag"`
	Content string `json:"content"`
}

// Send 发送一张卡片。color 是飞书卡片的标题颜色，例如 red。
func (b *Bot) Send(ctx context.Context, color, title, body string) error {
	if r := []rune(body); len(r) > maxText {
		body = string(r[:maxText]) + "…"
	}
	// 用 plain_text 而不是 Markdown，内容中的 @所有人 和链接就不会生效。
	message := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"header":   map[string]any{"template": color, "title": text{"plain_text", "宝剑侍从：" + title}},
			"elements": []any{map[string]any{"tag": "div", "text": text{"plain_text", body}}},
		},
	}
	if b.secret != "" {
		timestamp := time.Now().Unix()
		message["timestamp"], message["sign"] = strconv.FormatInt(timestamp, 10), sign(timestamp, b.secret)
	}
	data, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("发送飞书消息失败：%w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.webhook, bytes.NewReader(data))
	if err != nil {
		return errors.New("发送飞书消息失败：地址有误")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) { // 去掉错误中的地址
			err = urlErr.Err
		}
		return fmt.Errorf("发送飞书消息失败：%w", err)
	}
	defer resp.Body.Close()
	return check(resp)
}

// sign 按飞书的要求签名：时间戳和密钥一起作为 HMAC 的密钥，内容为空。
func sign(timestamp int64, secret string) string {
	mac := hmac.New(sha256.New, fmt.Appendf(nil, "%d\n%s", timestamp, secret))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

var reasons = map[int]string{
	19021: "签名校验失败，请检查签名密钥和服务器时间",
	19022: "服务器的 IP 不在机器人的白名单中",
	19024: "消息不含机器人要求的关键词，请把关键词设为 宝剑侍从",
	11232: "发送过于频繁",
}

func check(resp *http.Response) error {
	var result struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return fmt.Errorf("飞书没有返回有效结果，状态码 %d", resp.StatusCode)
	}
	if result.Code == 0 && resp.StatusCode == http.StatusOK {
		return nil
	}
	reason := reasons[result.Code]
	if reason == "" {
		reason = result.Msg
	}
	return fmt.Errorf("飞书拒绝了消息（%d）：%s", result.Code, reason)
}
