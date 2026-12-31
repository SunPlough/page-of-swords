package monitor

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/store"
)

type endpoints struct{ local, remote netip.AddrPort }

// dynamicPort 及以上的端口常由系统临时分配，每次启动都可能不同。
const dynamicPort = 32768

// isExternal 判断地址是否在互联网上，而不是本机或内网。
func isExternal(a netip.Addr) bool { return a.IsGlobalUnicast() && !a.IsPrivate() }

// scan 查看监听端口和连接，判断上次之后新出现的。
func (w *watcher) scan(now time.Time) error {
	table, err := Connections()
	if err != nil {
		w.warn(err)
		return nil
	}
	return w.compare(table, w.lookup(), now)
}

// lookup 返回按 PID 查找进程的函数。只有真正需要时才读取进程列表，并且只读一次。
func (w *watcher) lookup() func(pid int) Process {
	var list map[int]Process
	return func(pid int) Process {
		if list == nil {
			processes, err := Processes()
			w.warn(err)
			list = byPID(processes)
		}
		return list[pid]
	}
}

func (w *watcher) compare(table []Connection, find func(pid int) Process, now time.Time) error {
	known := w.known
	w.known = make(map[endpoints]bool, len(table))
	ports := map[uint16]bool{}
	var fresh []Connection
	for _, c := range table {
		key := endpoints{c.Local, c.Remote}
		w.known[key] = true
		if c.State == StateListen {
			ports[c.Local.Port()] = true
		}
		if !known[key] {
			fresh = append(fresh, c)
		}
	}
	for _, c := range fresh {
		var err error
		if c.State == StateListen {
			err = w.listening(c, find, now)
		} else if isExternal(c.Remote.Addr()) && !ports[c.Local.Port()] { // 本地端口在监听，说明是别人连进来的
			err = w.connected(c, find(c.PID), now)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (w *watcher) listening(c Connection, find func(pid int) Process, now time.Time) error {
	if c.Local.Addr().IsLoopback() {
		return nil // 只有本机能连接
	}
	p := find(c.PID)
	w.recognize(c, p)
	path := cmp.Or(p.Path, p.Name, "未知程序")
	port := fmt.Sprint(c.Local.Port())
	key := "监听|" + path + "|" + port
	if c.Local.Port() >= dynamicPort {
		key = "监听|" + path + "|临时端口"
	}
	if w.firstRun {
		return w.Store.Learn(key) // 无法判断已有的端口是否正常，交给日常体检
	}
	seen, err := w.Store.Seen(key)
	if err != nil || seen {
		return err
	}
	if !w.once(key) {
		return nil
	}
	return w.report(store.Record{Time: now, Level: store.Strong, Reason: "出现新的监听端口", Detail: path + " 监听端口 " + port, Key: key})
}

// recognize 把监听 80 和 443 端口的程序识别为网站程序。
func (w *watcher) recognize(c Connection, p Process) {
	name := programName(p.Name)
	if port := c.Local.Port(); port != 80 && port != 443 || p.Name == "" {
		return
	}
	// IIS 等程序的端口由 Windows 内核代为监听，看不出真正的程序。
	if slices.Contains([]string{"system", "svchost"}, name) || slices.Contains(w.web, name) {
		return
	}
	w.web = append(w.web, name)
	w.Print("识别到网站程序：" + printable(name))
}

// connected 判断一条连接外部地址的连接。只关心网站程序和它启动的程序。
func (w *watcher) connected(c Connection, p Process, now time.Time) error {
	started, inTree := w.tree[c.PID]
	if !inTree && !w.isWeb(cmp.Or(p.Path, p.Name)) {
		return nil
	}
	name := cmp.Or(started.name, programName(cmp.Or(p.Path, p.Name)))
	r := store.Record{
		Time:   now,
		Reason: "网站连接了没见过的外部地址",
		Detail: name + " 连接 " + c.Remote.String(),
		Key:    "连接|" + name + "|" + c.Remote.Addr().String(),
	}
	if !started.suspicious {
		return w.judge(r)
	}
	seen, err := w.Store.Seen(r.Key)
	if err != nil || seen {
		return err
	}
	r.Level, r.Reason = store.Strong, "网站启动的可疑程序连接了外部地址"
	return w.report(r)
}
