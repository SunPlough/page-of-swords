// Package tools 是主控智能体的工具列表。智能体只能通过这里的工具接触服务器。
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/alert"
	"github.com/SunPlough/page-of-swords/project/internal/llm"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

// 工具的种类，对应主控智能体的三个步骤。
const (
	KindCheck   = "检查"
	KindAlert   = "报警"
	KindRespond = "处置"
)

// Tool 是一个工具。
type Tool struct {
	Kind        string
	Name        string
	Description string
	parameters  string // JSON Schema
	run         func(ctx context.Context, args string) (any, error)
}

// List 是工具列表。
type List []Tool

// Deps 是工具依赖的组件。
type Deps struct {
	SiteDirs   []string
	AccessLogs []string
	Alerts     *alert.Log
	// Notify 把新的报警告诉维护者。
	Notify func(alert.Alert)
	// Proposer 接收处置申请，由它决定立即执行还是等待确认，智能体无法绕过。
	Proposer Proposer
}

// Proposer 接收处置申请。
type Proposer interface {
	Propose(ctx context.Context, req respond.Request) (respond.Action, error)
}

// New 创建工具列表。新增工具时在这里登记。
func New(deps Deps) List {
	return List{
		listProcesses(),
		listConnections(),
		listRecentScripts(deps.SiteDirs),
		inspectFile(deps.SiteDirs),
		listFiles(),
		listSensitiveFiles(deps.SiteDirs),
		queryAccessLog(deps.AccessLogs),
		listLogins(),
		listAutostart(),
		listAccounts(),
		raiseAlert(deps.Alerts, deps.Notify),
		quarantineFile(deps.Proposer),
		blockIP(deps.Proposer),
		closePort(deps.Proposer),
		disableAutostart(deps.Proposer),
		killProcess(deps.Proposer),
	}
}

// Definitions 返回提供给模型的工具说明。
func (l List) Definitions() []llm.Tool {
	var definitions []llm.Tool
	for _, t := range l {
		definitions = append(definitions, llm.Tool{Type: "function", Function: llm.ToolFunction{
			Name: t.Name, Description: t.Description, Parameters: json.RawMessage(t.parameters),
		}})
	}
	return definitions
}

// Find 按名称查找工具。
func (l List) Find(name string) (Tool, bool) {
	for _, t := range l {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// Run 执行工具，返回 JSON 格式的结果。args 由模型生成，先校验再使用。
func (t Tool) Run(ctx context.Context, args string) (string, error) {
	result, err := t.run(ctx, args)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(result)
	if err != nil {
		return "", fmt.Errorf("整理结果失败：%w", err)
	}
	return string(data), nil
}

// withArgs 把模型给出的 JSON 参数转成 T，多余或类型不符的字段会报错。
func withArgs[T any](f func(ctx context.Context, args T) (any, error)) func(context.Context, string) (any, error) {
	return func(ctx context.Context, raw string) (any, error) {
		var args T
		if strings.TrimSpace(raw) == "" { // 有的模型在没有参数时返回空字符串
			raw = "{}"
		}
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&args); err != nil {
			return nil, fmt.Errorf("参数有误：%w", err)
		}
		return f(ctx, args)
	}
}
