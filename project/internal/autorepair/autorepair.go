// Package autorepair 决定一项处置能否自动执行。
//
// 模型的判断可能出错，也可能被日志中的内容误导，所以只有程序在本机也找到证据时才自动执行，
// 否则留给维护者确认。
package autorepair

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

// dailyLimit 是 24 小时内自动执行的上限，避免判断有误时造成大面积影响。
const dailyLimit = 10

// By 是自动执行时记录的批准人。
const By = "自动"

// Responder 保存并执行处置。
type Responder interface {
	Prepare(ctx context.Context, req respond.Request) (respond.Action, error)
	Submit(a respond.Action) (respond.Action, error)
	Approve(ctx context.Context, id int, by string) (respond.Action, error)
	Actions() ([]respond.Action, error)
}

// Repairer 接收智能体的处置申请，能自动执行的立即执行，其余等待确认。
type Repairer struct {
	Responder  Responder
	Kinds      []string // 允许自动执行的种类
	SiteDirs   []string
	AccessLogs []string
	// Releasing 判断网站是否正在发布，发布期间出现新脚本是正常的。
	Releasing func() (bool, error)
	// Notify 把结果告诉维护者。
	Notify func(respond.Action)
}

// Propose 处理一次申请。返回的处置状态可能是已执行、执行失败或等待确认。
func (r *Repairer) Propose(ctx context.Context, req respond.Request) (respond.Action, error) {
	a, err := r.Responder.Prepare(ctx, req)
	if err != nil {
		return respond.Action{}, err
	}
	v, err := r.judge(ctx, a)
	if err != nil {
		return respond.Action{}, err
	}
	a.Auto, a.Evidence = v.ok, v.why
	if a, err = r.Responder.Submit(a); err != nil {
		return respond.Action{}, err
	}
	if a.Auto {
		a, err = r.Responder.Approve(ctx, a.ID, By)
		if err != nil && a.Status != respond.StatusFailed { // 没能执行，或执行后没能留下记录
			return respond.Action{}, err
		}
	}
	r.Notify(a)
	return a, nil
}

// verdict 是能否自动执行的结论，why 是证据或不能自动执行的原因。
type verdict struct {
	ok  bool
	why string
}

func confirmed(format string, args ...any) verdict {
	return verdict{true, fmt.Sprintf(format, args...)}
}
func unsure(format string, args ...any) verdict { return verdict{false, fmt.Sprintf(format, args...)} }

// judge 先核实证据，再看设置和次数是否允许。不能自动执行时也附上证据，供维护者判断。
func (r *Repairer) judge(ctx context.Context, a respond.Action) (verdict, error) {
	v, err := r.verify(ctx, a)
	if err != nil || !v.ok && slices.Contains(r.Kinds, a.Kind) {
		return v, err
	}
	if !slices.Contains(r.Kinds, a.Kind) {
		return unsure("%s。这种处置设置为需要确认", v.why), nil
	}
	list, err := r.Responder.Actions()
	if err != nil {
		return verdict{}, err
	}
	recent := 0
	for _, old := range list {
		if old.Auto && time.Since(old.CreatedAt) < 24*time.Hour {
			recent++
		}
	}
	if recent >= dailyLimit {
		return unsure("%s。24 小时内已自动执行 %d 次，达到上限", v.why, recent), nil
	}
	return v, nil
}

// verify 在本机寻找证据。
func (r *Repairer) verify(ctx context.Context, a respond.Action) (verdict, error) {
	switch a.Kind {
	case respond.QuarantineFile:
		return r.judgeFile(ctx, a.File.Path)
	case respond.BlockIP:
		return r.judgeAddress(ctx, a.Address.IP.String())
	case respond.ClosePort:
		return judgePort(a.Port.Port)
	case respond.DisableAutostart:
		return judgeAutostart(a.Autostart.Autostart), nil
	case respond.KillProcess:
		return judgeProcess(a.Process.Path), nil
	}
	return unsure("程序无法核实这种处置"), nil
}
