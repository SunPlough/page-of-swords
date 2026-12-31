// Package agent 是主控智能体：定时或被唤醒后，依次完成检查、报警和处置。
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	"github.com/SunPlough/page-of-swords/project/internal/alert"
	"github.com/SunPlough/page-of-swords/project/internal/llm"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
	"github.com/SunPlough/page-of-swords/project/internal/tools"
)

// maxRounds 限制一次检查中请求模型的次数，避免无休止地调用工具。
const maxRounds = 12

// Model 是大模型。
type Model interface {
	Chat(ctx context.Context, messages []llm.Message, tools []llm.Tool) (llm.Reply, error)
}

// Agent 是主控智能体。
type Agent struct {
	Model    Model
	Tools    tools.List
	SiteDirs []string
	// Alerts 和 Actions 提供历史记录，避免重复报警和重复申请。
	Alerts  *alert.Log
	Actions func() ([]respond.Action, error)
	Log     *log.Logger
	// Report 在 Loop 的每次检查开始和结束时调用。
	Report func(Round)
}

// Inspect 完成一次检查、报警和处置，返回总结。trigger 是这次检查的起因。
func (a *Agent) Inspect(ctx context.Context, trigger string) (string, error) {
	briefing, err := a.briefing(trigger)
	if err != nil {
		return "", err
	}
	messages := []llm.Message{
		{Role: llm.RoleSystem, Content: systemPrompt},
		{Role: llm.RoleUser, Content: briefing},
	}
	definitions := a.Tools.Definitions()
	checked := false
	for range maxRounds {
		reply, err := a.Model.Chat(ctx, messages, definitions)
		if err != nil {
			return "", err
		}
		a.Log.Printf("模型用量：输入 %d token，输出 %d token", reply.PromptTokens, reply.CompletionTokens)
		if len(reply.Message.ToolCalls) == 0 {
			if !checked {
				return "", errors.New("模型没有查看服务器就给出了结论，不予采用")
			}
			return reply.Message.Content, nil
		}
		messages = append(messages, reply.Message)
		for _, call := range reply.Message.ToolCalls {
			result, ok := a.call(ctx, call)
			checked = checked || ok
			messages = append(messages, llm.Message{Role: llm.RoleTool, ToolCallID: call.ID, Content: result})
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	return "", fmt.Errorf("请求模型 %d 次后仍未完成检查", maxRounds)
}

// call 执行一次工具调用。出错时把原因告诉模型，由它换一种方式。checked 表示成功完成了一项检查。
func (a *Agent) call(ctx context.Context, call llm.ToolCall) (result string, checked bool) {
	name := call.Function.Name
	tool, ok := a.Tools.Find(name)
	if !ok {
		a.Log.Printf("模型调用了不存在的工具 %q", name)
		return errorResult(fmt.Errorf("没有名为 %q 的工具", name)), false
	}
	result, err := tool.Run(ctx, call.Function.Arguments)
	if err != nil {
		a.Log.Printf("[%s] %s 失败：%v", tool.Kind, name, err)
		return errorResult(err), false
	}
	a.Log.Printf("[%s] %s 完成", tool.Kind, name)
	return result, tool.Kind == tools.KindCheck
}

func errorResult(err error) string {
	data, _ := json.Marshal(map[string]string{"error": err.Error()})
	return string(data)
}
