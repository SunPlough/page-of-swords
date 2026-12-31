package tools

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/alert"
)

var alertLevels = []string{"提示", "警告", "严重"}

func raiseAlert(log *alert.Log, notify func(alert.Alert)) Tool {
	type args struct {
		Level  string `json:"level"`
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	return Tool{
		Kind:        KindAlert,
		Name:        "raise_alert",
		Description: "向维护者报警。一个问题报一次，写清楚依据。",
		parameters: `{"type":"object","properties":{` +
			`"level":{"type":"string","enum":["提示","警告","严重"],"description":"提示：值得留意；警告：需要尽快处理；严重：很可能已被攻破"},` +
			`"title":{"type":"string","description":"一句话说明问题"},` +
			`"detail":{"type":"string","description":"看到了什么、可能意味着什么、建议怎么做、缺少哪些证据"}},` +
			`"required":["level","title","detail"]}`,
		run: withArgs(func(_ context.Context, in args) (any, error) {
			if !slices.Contains(alertLevels, in.Level) {
				return nil, errors.New("level 必须是 提示、警告、严重 之一")
			}
			if strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.Detail) == "" {
				return nil, errors.New("title 和 detail 不能为空")
			}
			a := alert.Alert{Time: time.Now(), Level: in.Level, Title: in.Title, Detail: in.Detail}
			notify(a) // 先通知，保存失败也不能漏掉报警
			if err := log.Add(a); err != nil {
				return nil, err
			}
			return map[string]string{"status": "已报警"}, nil
		}),
	}
}
