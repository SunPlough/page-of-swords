package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// 消息的角色。
const (
	RoleSystem    = "system"
	RoleUser      = "user"
	RoleAssistant = "assistant"
	RoleTool      = "tool"
)

// Message 是对话中的一条消息。
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	// ReasoningContent 是模型的思考过程。使用工具时，DeepSeek 要求在后续请求中原样传回。
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
	// ToolCallID 只用于 tool 消息，指明这是哪次调用的结果。
	ToolCallID string `json:"tool_call_id,omitempty"`
}

// ToolCall 是模型发起的一次工具调用。
type ToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name string `json:"name"`
		// Arguments 是模型生成的 JSON 文本，使用前必须校验。
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// Tool 是提供给模型的工具说明。
type Tool struct {
	Type     string       `json:"type"`
	Function ToolFunction `json:"function"`
}

// ToolFunction 描述工具的用途和参数，Parameters 是 JSON Schema。
type ToolFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

// Reply 是模型的完整回复，可能是文字，也可能是工具调用。
type Reply struct {
	Message          Message
	PromptTokens     int
	CompletionTokens int
}

type chatRequest struct {
	Model           string    `json:"model"`
	Messages        []Message `json:"messages"`
	Tools           []Tool    `json:"tools,omitempty"`
	ReasoningEffort string    `json:"reasoning_effort,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message      Message `json:"message"`
		FinishReason string  `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

func parseReply(data []byte) (Reply, error) {
	var r chatResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return Reply{}, fmt.Errorf("无法解析接口返回的内容：%w", err)
	}
	if len(r.Choices) == 0 {
		return Reply{}, errors.New("接口没有返回任何回复")
	}
	choice := r.Choices[0]
	switch choice.FinishReason {
	case "stop", "tool_calls":
	case "length":
		return Reply{}, errors.New("模型的回复过长，已被截断")
	case "content_filter":
		return Reply{}, errors.New("模型的回复被内容审核拦截")
	case "insufficient_system_resource", "aborted": // DeepSeek 在服务端中断生成时返回
		return Reply{}, &temporaryError{error: errors.New("服务端中断了生成")}
	default:
		return Reply{}, fmt.Errorf("模型没有正常结束回复：%q", choice.FinishReason)
	}
	if len(choice.Message.ToolCalls) == 0 && strings.TrimSpace(choice.Message.Content) == "" {
		return Reply{}, errors.New("模型返回了空内容")
	}
	return Reply{
		Message:          choice.Message,
		PromptTokens:     r.Usage.PromptTokens,
		CompletionTokens: r.Usage.CompletionTokens,
	}, nil
}
