package agent

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/alert"
	"github.com/SunPlough/page-of-swords/project/internal/autorepair"
	"github.com/SunPlough/page-of-swords/project/internal/llm"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
	"github.com/SunPlough/page-of-swords/project/internal/tools"
)

// script 按顺序返回预先写好的回复，并记录收到的消息。
type script struct {
	replies  []llm.Message
	received [][]llm.Message
}

func (s *script) Chat(_ context.Context, messages []llm.Message, _ []llm.Tool) (llm.Reply, error) {
	s.received = append(s.received, slices.Clone(messages))
	if len(s.replies) == 0 {
		return llm.Reply{}, errors.New("模型不可用")
	}
	reply := s.replies[0]
	s.replies = s.replies[1:]
	return llm.Reply{Message: reply}, nil
}

func text(content string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: content}
}

func use(name, args string) llm.Message {
	call := llm.ToolCall{ID: "call_" + name, Type: "function"}
	call.Function.Name, call.Function.Arguments = name, args
	return llm.Message{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{call}}
}

func newAgent(t *testing.T, model Model, site string) (*Agent, *respond.Responder) {
	t.Helper()
	data := t.TempDir()
	responder, err := respond.New(respond.Options{SiteDirs: []string{site}, DataDir: data})
	if err != nil {
		t.Fatal(err)
	}
	alerts := alert.NewLog(data)
	repairer := &autorepair.Repairer{ // 没有允许自动执行的种类，全部等待确认
		Responder: responder, SiteDirs: []string{site}, Notify: func(respond.Action) {},
	}
	return &Agent{
		Model: model,
		Tools: tools.New(tools.Deps{
			SiteDirs: []string{site}, Alerts: alerts, Notify: func(alert.Alert) {}, Proposer: repairer,
		}),
		SiteDirs: []string{site}, Alerts: alerts, Actions: responder.Actions,
		Log: log.New(io.Discard, "", 0), Report: func(Round) {},
	}, responder
}

func TestInspectChecksAlertsAndProposes(t *testing.T) {
	site, _ := filepath.EvalSymlinks(t.TempDir())
	shell := filepath.Join(site, "a.php")
	if err := os.WriteFile(shell, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	model := &script{replies: []llm.Message{
		use("list_recent_scripts", `{"hours":24}`),
		use("raise_alert", `{"level":"警告","title":"可疑脚本","detail":"上传目录出现 a.php"}`),
		use("quarantine_file", `{"target":"`+filepath.ToSlash(shell)+`","reason":"来历不明"}`),
		use("run_shell", `{"cmd":"rm -rf /"}`),
		text("发现一个可疑脚本，已申请隔离。"),
		// 第二次检查
		use("list_recent_scripts", `{"hours":24}`),
		text("没有新情况。"),
	}}
	a, responder := newAgent(t, model, site)
	summary, err := a.Inspect(t.Context(), "测试")
	if err != nil || !strings.Contains(summary, "可疑脚本") {
		t.Fatal(summary, err)
	}

	last := func(round int) string { m := model.received[round]; return m[len(m)-1].Content }
	if !strings.Contains(last(1), "a.php") {
		t.Errorf("模型没有收到检查结果：%s", last(1))
	}
	if !strings.Contains(last(4), "没有名为") {
		t.Errorf("不存在的工具应返回错误：%s", last(4))
	}
	actions, err := responder.Actions()
	if err != nil || len(actions) != 1 || actions[0].Status != respond.StatusPending {
		t.Errorf("应有一个等待确认的申请：%+v，%v", actions, err)
	}
	if _, err := os.Stat(shell); err != nil {
		t.Errorf("确认之前不应移动文件：%v", err)
	}

	if _, err := a.Inspect(t.Context(), "测试"); err != nil {
		t.Fatal(err)
	}
	if briefing := model.received[5][1].Content; !strings.Contains(briefing, "可疑脚本") || !strings.Contains(briefing, "等待确认") {
		t.Errorf("第二次检查应带上历史记录：%s", briefing)
	}
}

func TestInspectRejectsUnfoundedConclusion(t *testing.T) {
	a, _ := newAgent(t, &script{replies: []llm.Message{text("一切正常。")}}, t.TempDir())
	if _, err := a.Inspect(t.Context(), "测试"); err == nil {
		t.Error("没有检查就下结论，应当报错")
	}
}

func TestInspectStopsAfterMaxRounds(t *testing.T) {
	model := &script{replies: slices.Repeat([]llm.Message{use("nope", `{}`)}, maxRounds+5)}
	a, _ := newAgent(t, model, t.TempDir())
	if _, err := a.Inspect(t.Context(), "测试"); err == nil || len(model.received) != maxRounds {
		t.Errorf("请求了 %d 次，%v", len(model.received), err)
	}
}

// synctest 使用虚拟时钟，几个小时的循环可以立即测完。
func TestLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		model := &script{} // 每次都失败，循环也应继续
		a, _ := newAgent(t, model, t.TempDir())
		ctx, cancel := context.WithCancel(t.Context())
		wake := make(chan string)
		done := make(chan struct{})
		var reported []Round
		a.Report = func(r Round) { reported = append(reported, r) }
		go func() { a.Loop(ctx, time.Hour, wake); close(done) }()

		expect := func(count int, trigger string) {
			t.Helper()
			synctest.Wait()
			if len(model.received) != count {
				t.Fatalf("检查了 %d 次，应为 %d 次", len(model.received), count)
			}
			if got := model.received[count-1][1].Content; !strings.Contains(got, trigger) {
				t.Errorf("起因应包含 %q：%s", trigger, got)
			}
		}
		expect(1, "首次检查")
		time.Sleep(time.Hour)
		expect(2, "定时检查")
		time.Sleep(30 * time.Minute)
		wake <- "维护者手动检查"
		expect(3, "维护者手动检查")
		time.Sleep(30 * time.Minute)
		expect(4, "定时检查")

		cancel()
		<-done
		if len(reported) != 8 || !reported[0].End.IsZero() || reported[1].Err == nil || reported[1].End.IsZero() {
			t.Errorf("每次检查都应报告开始和结束：%+v", reported)
		}
	})
}
