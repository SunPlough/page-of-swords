package monitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/collect"
	"github.com/SunPlough/page-of-swords/project/internal/store"
)

// Watch 持续监控网站启动的程序、网络连接、CPU 占用和网站文件，直到 ctx 结束。全程不调用大模型。
// 只有无法保存记录时才返回错误，读取系统数据失败只会提示。
func Watch(ctx context.Context, o Options) error {
	w, err := newWatcher(o, time.Now())
	if err != nil {
		return err
	}
	changes := make(chan string, 1024)
	records, stopped := w.follow(ctx)
	if err := w.begin(ctx, changes); err != nil {
		return err
	}
	second, minute, day := time.NewTicker(time.Second), time.NewTicker(time.Minute), time.NewTicker(24*time.Hour)
	defer second.Stop()
	defer minute.Stop()
	defer day.Stop()

	polling := records == nil
	for err == nil {
		select {
		case <-ctx.Done():
			return w.saveCursor()
		case r := <-records:
			err = w.record(r)
		case reason := <-stopped:
			polling = true
			w.explainPolling(reason)
		case path := <-changes:
			w.pending[path] = 0
		case f := <-w.failures:
			w.siteFailed(f)
		case now := <-second.C:
			err = w.everySecond(now, polling)
		case now := <-minute.C:
			err = errors.Join(w.measure(now), w.watchSites(ctx, changes), w.saveCursor())
		case now := <-day.C:
			err = w.Store.Clean(now)
		}
	}
	return fmt.Errorf("监控已停止：%w", err)
}

// follow 开始接收系统记录。系统没有打开记录时返回 nil，改为每秒查看进程列表。
func (w *watcher) follow(ctx context.Context) (<-chan collect.Record, <-chan error) {
	if err := collect.Ready(); err != nil {
		w.explainPolling(err)
		return nil, nil
	}
	records, stopped := make(chan collect.Record, 1024), make(chan error, 1)
	go func() {
		if err := collect.Records(ctx, w.cursor, records); err != nil {
			stopped <- err
		}
	}()
	w.Print("程序启动：读取系统记录")
	return records, stopped
}

func (w *watcher) explainPolling(reason error) {
	w.Print("程序启动：每秒查看一次进程列表，会漏掉很快结束的命令。\n原因：" + reason.Error())
}

// begin 检查监控开始之前就存在的端口、进程、连接和文件。
func (w *watcher) begin(ctx context.Context, changes chan<- string) error {
	now := time.Now()
	if err := w.Store.Clean(now); err != nil {
		return err
	}
	table, err := Connections()
	w.warn(err)
	for _, c := range table { // 先识别网站程序，才能判断哪些进程由它启动
		if c.State == StateListen {
			p, _ := FindProcess(c.PID)
			w.recognize(c, p)
		}
	}
	if err := errors.Join(w.poll(now), w.compare(table, w.lookup(), now), w.measure(now), w.watchSites(ctx, changes)); err != nil {
		return err
	}
	if w.firstRun {
		w.firstRun = false
		if err := w.Store.SetState("learning_until", strconv.FormatInt(w.learningUntil.Unix(), 10)); err != nil {
			return err
		}
	}
	w.summarize(now)
	return nil
}

func (w *watcher) summarize(now time.Time) {
	var web []string
	for _, p := range w.running {
		if name := programName(p.Name); w.isWeb(p.Name) && !slices.Contains(web, name) {
			web = append(web, name)
		}
	}
	if len(web) == 0 {
		w.Print("网站程序：没有找到正在运行的，请在配置的 monitor.web_processes 中填写")
	} else {
		w.Print("网站程序：" + strings.Join(web, "、"))
	}
	if len(w.SiteDirs) == 0 {
		w.Print("网站文件：没有填写 agent.site_dirs，不监控")
	} else {
		w.Print("网站文件：" + strings.Join(w.SiteDirs, "、"))
	}
	if now.Before(w.learningUntil) {
		w.Print("学习期到 " + w.learningUntil.Format("2006-01-02 15:04") + " 结束，期间只提醒明显可疑的行为")
	}
	w.Print("监控已启动")
}

func (w *watcher) everySecond(now time.Time, polling bool) error {
	if err := w.checkPending(now); err != nil {
		return err
	}
	if polling {
		if err := w.poll(now); err != nil {
			return err
		}
	}
	return w.scan(now)
}

func (w *watcher) record(r collect.Record) error {
	if r.Cursor != "" {
		w.cursor = r.Cursor
	}
	switch {
	case r.Start != nil:
		return w.started(*r.Start)
	case r.Login != nil:
		return w.Store.CountLogin(r.Login.Time, r.Login.IP, printable(r.Login.User), r.Login.OK)
	case r.Problem != "" && w.once(r.Problem):
		// 攻击者可能故意制造大量或异常的记录来掩盖行踪，因此作为弱信号保留。
		return w.report(store.Record{Time: time.Now(), Level: store.Weak, Reason: "系统记录有缺失", Detail: r.Problem})
	}
	return nil
}

func (w *watcher) saveCursor() error {
	if w.cursor == "" {
		return nil
	}
	return w.Store.SetState("cursor", w.cursor)
}
