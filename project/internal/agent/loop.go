package agent

import (
	"context"
	"time"
)

// Round 是一次检查。检查结束之前 End 为零值。
type Round struct {
	Trigger    string
	Start, End time.Time
	Summary    string
	Err        error
}

// Loop 启动后先检查一次，之后每隔 interval 检查一次，从 wake 收到起因时立即检查，直到 ctx 结束。
// 检查逐次进行：检查期间收到的起因会在这次结束后处理。单次检查失败不会中断循环。
func (a *Agent) Loop(ctx context.Context, interval time.Duration, wake <-chan string) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	trigger := "启动后的首次检查"
	for {
		a.round(ctx, trigger)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trigger = "定时检查"
		case trigger = <-wake:
		}
	}
}

func (a *Agent) round(ctx context.Context, trigger string) {
	r := Round{Trigger: trigger, Start: time.Now()}
	a.Log.Printf("开始检查：%s", trigger)
	a.Report(r)
	r.Summary, r.Err = a.Inspect(ctx, trigger)
	r.End = time.Now()
	if ctx.Err() != nil { // 主动停止不算失败
		return
	}
	if r.Err != nil {
		a.Log.Printf("检查失败：%v", r.Err)
	} else {
		a.Log.Printf("检查完成：%s", r.Summary)
	}
	a.Report(r)
}
