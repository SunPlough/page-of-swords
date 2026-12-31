package monitor

import (
	"cmp"
	"fmt"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/store"
)

const (
	busyShare   = 0.8 // 占用单个核心的比例
	busyMinutes = 10
)

// measure 每分钟统计一次 CPU 占用，找出长期占满 CPU 的程序，并清理已退出的程序。
func (w *watcher) measure(now time.Time) error {
	list, err := Processes()
	if err != nil {
		w.warn(err)
		return nil
	}
	alive := byPID(list)
	elapsed := now.Sub(w.sampled)
	for _, p := range list {
		old, ok := w.sample[p.PID]
		if !ok || !old.Same(p) || float64(p.cpuTime-old.cpuTime) < busyShare*float64(elapsed) {
			delete(w.busy, p.PID)
			continue
		}
		w.busy[p.PID]++
		if w.busy[p.PID] == busyMinutes {
			if err := w.overloaded(p, now); err != nil {
				return err
			}
		}
	}
	for pid := range w.busy {
		if _, ok := alive[pid]; !ok {
			delete(w.busy, pid)
		}
	}
	w.sample, w.sampled = alive, now
	w.forget(alive)
	return nil
}

// overloaded 判断长期占满 CPU 的程序。挖矿程序需要连接矿池，因此同时连接外部地址时直接算可疑。
func (w *watcher) overloaded(p Process, now time.Time) error {
	path := cmp.Or(p.Path, p.Name)
	r := store.Record{
		Time:   now,
		Reason: "程序长期占用大量 CPU",
		Detail: fmt.Sprintf("%s（PID %d）连续 %d 分钟占满至少一个核心", path, p.PID, busyMinutes),
		Key:    "CPU|" + path,
	}
	table, err := Connections()
	w.warn(err)
	for _, c := range table {
		if c.PID != p.PID || c.State == StateListen || !isExternal(c.Remote.Addr()) {
			continue
		}
		seen, err := w.Store.Seen(r.Key + "|外连")
		if err != nil || seen {
			return err
		}
		r.Key += "|外连"
		r.Level, r.Reason = store.Strong, "程序长期占用大量 CPU 并连接外部地址"
		r.Detail += "，正在连接 " + c.Remote.String()
		return w.report(r)
	}
	return w.judge(r)
}
