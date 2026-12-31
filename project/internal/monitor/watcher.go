package monitor

import (
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/store"
)

// Options 是常驻监控的设置。
type Options struct {
	Store *store.Store
	// SiteDirs 是网站目录，留空则不监控网站文件。
	SiteDirs []string
	// IgnoreDirs 是不监控的目录，例如会自动生成脚本的模板缓存。
	IgnoreDirs []string
	// WebProcesses 是内置名单之外的网站程序名。
	WebProcesses []string
	// LearningDays 是首次运行后的学习天数。
	LearningDays int
	// Print 向维护者显示运行情况和可疑事件。
	Print func(string)
}

// watcher 保存监控的运行状态，只在一个 goroutine 中使用。
type watcher struct {
	Options

	firstRun      bool
	learningUntil time.Time
	cursor        string // 系统记录读到的位置

	web      []string           // 网站程序名
	tree     map[int]child      // 网站启动的程序，以 PID 为键
	running  map[int]Process    // 上次看到的进程，用来发现新进程
	known    map[endpoints]bool // 上次看到的连接和监听端口
	sample   map[int]Process    // 一分钟前的进程，用来计算 CPU 占用
	sampled  time.Time
	busy     map[int]int             // 进程连续占满 CPU 的分钟数
	recent   map[string]time.Time    // 最近提示过的内容，避免重复
	pending  map[string]int          // 有变化、等待检查的路径，以及已尝试的次数
	sites    map[string]*watchedSite // 正在监听的网站目录
	failures chan siteFailure
}

func newWatcher(o Options, now time.Time) (*watcher, error) {
	w := &watcher{
		Options: o,
		web:     slices.Clone(webPrograms),
		tree:    map[int]child{}, busy: map[int]int{}, recent: map[string]time.Time{},
		pending: map[string]int{}, sites: map[string]*watchedSite{}, failures: make(chan siteFailure),
	}
	w.SiteDirs = nil
	for _, dir := range o.SiteDirs {
		w.SiteDirs = append(w.SiteDirs, filepath.Clean(dir)) // 与清单中的路径写法一致，例如 D:/www 改为 D:\www
	}
	for _, name := range o.WebProcesses {
		w.web = append(w.web, programName(name))
	}
	saved, err := o.Store.State("learning_until")
	if err != nil {
		return nil, err
	}
	if w.cursor, err = o.Store.State("cursor"); err != nil {
		return nil, err
	}
	if saved == "" {
		w.firstRun = true
		w.learningUntil = now.AddDate(0, 0, o.LearningDays)
		return w, nil // 首次检查完成后才保存，中途退出时下次重新开始
	}
	seconds, err := strconv.ParseInt(saved, 10, 64)
	w.learningUntil = time.Unix(seconds, 0)
	return w, err
}

// report 保存一条记录。事件中出现新的原因时提醒维护者。
func (w *watcher) report(r store.Record) error {
	r.Detail = printable(r.Detail)
	id, first, err := w.Store.Add(r)
	if err != nil || !first {
		return err
	}
	event, err := w.Store.Event(id)
	if err != nil {
		return err
	}
	w.Print(fmt.Sprintf("可疑事件 %d（%s）：%s", id, strings.Join(event.Reasons(), "、"), r.Detail))
	return nil
}

// judge 处理不能单独断定可疑的行为：学习期内记为正常，之后没见过的作为弱信号。
func (w *watcher) judge(r store.Record) error {
	seen, err := w.Store.Seen(r.Key)
	if err != nil || seen {
		return err
	}
	if r.Time.Before(w.learningUntil) {
		if err := w.Store.Learn(r.Key); err != nil {
			return err
		}
		r.Level = store.Normal
	} else {
		r.Level = store.Weak
		if !w.once(r.Key) {
			return nil
		}
	}
	return w.report(r)
}

// once 在同样的内容一小时内第一次出现时返回 true。
func (w *watcher) once(key string) bool {
	if time.Since(w.recent[key]) < time.Hour {
		return false
	}
	w.recent[key] = time.Now()
	return true
}

// warn 显示读取系统数据时遇到的问题。这类问题可能是暂时的，不中断监控。
func (w *watcher) warn(err error) {
	if err != nil && w.once(err.Error()) {
		w.Print("注意：" + printable(err.Error()))
	}
}
