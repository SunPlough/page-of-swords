package monitor

import (
	"cmp"
	"slices"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/collect"
	"github.com/SunPlough/page-of-swords/project/internal/redact"
	"github.com/SunPlough/page-of-swords/project/internal/store"
)

// child 是网站启动的程序，包括它再启动的程序。
type child struct {
	name       string
	suspicious bool
	since      time.Time
}

func (w *watcher) isWeb(path string) bool { return slices.Contains(w.web, programName(path)) }

// started 判断一次程序启动。只关心网站程序启动的，以及它们再启动的程序。
func (w *watcher) started(s collect.Start) error {
	parent, inTree := w.tree[s.PPID]
	if !inTree {
		parent.name = programName(s.Parent)
	}
	delete(w.tree, s.PID) // 编号可能曾属于已退出的程序
	if !inTree && !w.isWeb(s.Parent) || isConsoleHost(s.Path) {
		return nil
	}

	name := programName(s.Path)
	command := redact.Command(s.Command)
	if command == "" {
		command = s.Path
	}
	r := store.Record{
		Time:   s.Time,
		Detail: parent.name + " 启动了 " + s.Path + "：" + command,
		Key:    "程序|" + parent.name + "|" + s.Path + "|" + commandPattern(command),
	}
	seen, err := w.Store.Seen(r.Key)
	if err != nil {
		return err
	}
	suspicious := !seen && (parent.suspicious || isTool(name))
	if inTree || !w.isWeb(name) { // 网站程序的工作进程仍按网站程序对待
		w.tree[s.PID] = child{name, suspicious, time.Now()}
	}
	if !suspicious {
		r.Reason = "网站启动了没见过的程序"
		return w.judge(r)
	}
	r.Level, r.Reason = store.Strong, "网站启动了命令行或系统工具"
	return w.report(r)
}

// poll 查看进程列表，找出上次之后新出现的进程。
// 启动监控时用它检查已经在运行的进程；读不到系统记录时每秒调用一次，会漏掉很快结束的程序。
func (w *watcher) poll(now time.Time) error {
	list, err := Processes()
	if err != nil {
		w.warn(err)
		return nil
	}
	return w.appeared(list, now)
}

func (w *watcher) appeared(list []Process, now time.Time) error {
	last := w.running
	w.running = byPID(list)
	fresh := map[int]Process{}
	for _, p := range list {
		if old, ok := last[p.PID]; !ok || !old.Same(p) {
			fresh[p.PID] = p
		}
	}
	// 必须先处理父进程，才能认出它启动的程序。启动时间只精确到秒，不能用来排序。
	var visit func(p Process) error
	visit = func(p Process) error {
		delete(fresh, p.PID)
		s := w.describe(p, now)
		if parent, ok := fresh[s.PPID]; ok {
			if err := visit(parent); err != nil {
				return err
			}
		}
		return w.started(s)
	}
	for _, p := range list {
		if _, ok := fresh[p.PID]; ok {
			if err := visit(p); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *watcher) describe(p Process, now time.Time) collect.Start {
	s := collect.Start{Time: now, PID: p.PID, Path: cmp.Or(p.Path, p.Name), Command: CommandLine(p.PID)}
	// Windows 会重复使用进程编号。父进程退出后，编号可能属于更晚启动的无关程序。
	parent, ok := w.running[p.PPID]
	if ok && !parent.StartedAt.After(p.StartedAt) {
		s.PPID, s.Parent = p.PPID, cmp.Or(parent.Path, parent.Name)
	}
	return s
}

func byPID(list []Process) map[int]Process {
	m := make(map[int]Process, len(list))
	for _, p := range list {
		m[p.PID] = p
	}
	return m
}

// forget 清理已经退出的程序。系统记录会晚到一会儿，因此多保留一分钟。
func (w *watcher) forget(alive map[int]Process) {
	for pid, c := range w.tree {
		if _, ok := alive[pid]; !ok && time.Since(c.since) > time.Minute {
			delete(w.tree, pid)
		}
	}
	for key, t := range w.recent {
		if time.Since(t) > time.Hour {
			delete(w.recent, key)
		}
	}
}
