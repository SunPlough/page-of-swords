package monitor

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/collect"
	"github.com/SunPlough/page-of-swords/project/internal/redact"
	"github.com/SunPlough/page-of-swords/project/internal/store"
)

// testWatcher 是学习期已经结束的监控。
type testWatcher struct {
	*watcher
	t       *testing.T
	printed []string
}

func newTestWatcher(t *testing.T, siteDirs ...string) *testWatcher {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	tw := &testWatcher{t: t}
	tw.watcher, err = newWatcher(Options{Store: s, SiteDirs: siteDirs, Print: func(line string) {
		t.Log(line)
		tw.printed = append(tw.printed, line)
	}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tw.firstRun = false
	return tw
}

func (w *testWatcher) start(pid, ppid int, parent, path, command string) {
	w.t.Helper()
	err := w.started(collect.Start{Time: time.Now(), PID: pid, PPID: ppid, Parent: parent, Path: path, Command: command})
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *testWatcher) reasons() []string {
	w.t.Helper()
	events, err := w.Store.Events(10)
	if err != nil {
		w.t.Fatal(err)
	}
	var reasons []string
	for _, e := range events {
		reasons = append(reasons, e.Reasons()...)
	}
	return reasons
}

func (w *testWatcher) expect(want ...string) {
	w.t.Helper()
	if got := w.reasons(); strings.Join(got, "|") != strings.Join(want, "|") {
		w.t.Errorf("事件原因为 %q，应为 %q", got, want)
	}
}

const (
	reasonTool   = "网站启动了命令行或系统工具"
	reasonScript = "网站目录出现新的脚本"
)

func TestWebProcessStartsShell(t *testing.T) {
	for _, c := range []struct{ parent, path string }{
		{"/usr/sbin/php-fpm8.2", "/usr/bin/dash"},
		{"/usr/sbin/nginx", "/usr/bin/python3.11"},
		{"/usr/sbin/apache2", "/usr/bin/curl"},
		{"/usr/sbin/nginx (deleted)", "/bin/bash"},
		{"w3wp.exe", "CMD.EXE"},
	} {
		w := newTestWatcher(t)
		w.start(100, 10, c.parent, c.path, "")
		w.expect(reasonTool)
	}
}

func TestUnrelatedProcessIsIgnored(t *testing.T) {
	w := newTestWatcher(t)
	w.start(100, 10, "/usr/sbin/cron", "/bin/sh", "sh -c backup")
	w.start(101, 100, "/bin/sh", "/usr/bin/curl", "curl example.com")
	w.expect()
	if len(w.tree) != 0 {
		t.Errorf("不应跟踪无关的程序：%v", w.tree)
	}
}

// 命令行启动的程序即使父进程已经退出、不在名单里，也要跟踪。
func TestDescendantsAreTracked(t *testing.T) {
	w := newTestWatcher(t)
	w.start(100, 10, "/usr/sbin/php-fpm", "/bin/sh", "sh -c /tmp/x")
	w.start(101, 100, "", "/tmp/x", "/tmp/x")
	events, _ := w.Store.Events(10)
	if len(events) != 1 || len(events[0].Records) != 2 {
		t.Fatalf("应合并为 1 个事件、2 条记录：%+v", events)
	}
	if len(w.printed) != 1 {
		t.Errorf("同一原因只应提醒一次：%q", w.printed)
	}
}

func TestReusedPIDIsNotTracked(t *testing.T) {
	w := newTestWatcher(t)
	w.start(100, 10, "/usr/sbin/php-fpm", "/bin/sh", "sh -c id")
	w.start(100, 1, "/usr/lib/systemd/systemd", "/usr/sbin/cron", "cron")
	w.start(101, 100, "/usr/sbin/cron", "/usr/local/bin/backup", "backup")
	events, _ := w.Store.Events(10)
	if len(events) != 1 || len(events[0].Records) != 1 {
		t.Errorf("编号被重复使用后不应继续跟踪：%+v", events)
	}
}

func TestConfirmedCommandIsQuiet(t *testing.T) {
	w := newTestWatcher(t)
	w.start(100, 10, "/usr/sbin/php-fpm", "/bin/sh", "sh -c convert /tmp/a1 -resize 200x200 /var/www/1.jpg")
	events, _ := w.Store.Events(1)
	if err := w.Store.MarkNormal(events[0].ID); err != nil {
		t.Fatal(err)
	}
	w.start(101, 10, "/usr/sbin/php-fpm", "/bin/sh", "sh -c convert /tmp/b7 -resize 640x480 /var/www/2.jpg")
	if events, _ := w.Store.Events(10); len(events) != 1 {
		t.Errorf("同样用法不应再提醒：%+v", events)
	}
	for i, command := range []string{
		"sh -c convert /tmp/b7;id -resize 640x480 /var/www/2.jpg",
		"sh -c convert /tmp/b7 -resize $(id) /var/www/2.jpg",
		"sh -c convert /tmp/b7 -resize 640x480 /var/www/2.jpg | sh",
	} {
		w.start(200+i, 10, "/usr/sbin/php-fpm", "/bin/sh", command)
		if events, _ := w.Store.Events(10); len(events) != 2 || len(events[0].Records) != i+1 {
			t.Errorf("拼接了其他命令，应当提醒：%s", command)
		}
	}
}

func TestSavedCommandHidesPassword(t *testing.T) {
	w := newTestWatcher(t)
	w.start(100, 10, "/usr/sbin/php-fpm", "/bin/sh", "sh -c mysqldump -psecret1 --password=secret2 shop\x1b[2J")
	events, _ := w.Store.Events(1)
	detail := events[0].Records[0].Detail
	if strings.Contains(detail, "secret") || strings.Contains(detail, "\x1b") || !strings.Contains(detail, "mysqldump") {
		t.Errorf("保存的内容有误：%q", detail)
	}
}

func TestLearningPeriod(t *testing.T) {
	w := newTestWatcher(t)
	w.learningUntil = time.Now().Add(time.Hour)
	w.start(100, 10, "/usr/sbin/php-fpm", "/usr/bin/ffmpeg", "ffmpeg -i 1.mp4")
	w.start(101, 10, "/usr/sbin/php-fpm", "/bin/sh", "sh -c id")
	w.expect(reasonTool) // 学习期内仍提醒明显可疑的行为

	w.learningUntil = time.Now().Add(-time.Hour)
	if seen, _ := w.Store.Seen("程序|php-fpm|/usr/bin/ffmpeg|ffmpeg -i *"); !seen {
		t.Error("学习期内见过的程序应记为正常")
	}
	if seen, _ := w.Store.Seen("程序|php-fpm|/bin/sh|sh -c id"); seen {
		t.Error("明显可疑的行为不能自动记为正常")
	}
}

func conn(state, local, remote string, pid int) Connection {
	c := Connection{State: state, Local: netip.MustParseAddrPort(local), PID: pid}
	if remote != "" {
		c.Remote = netip.MustParseAddrPort(remote)
	}
	return c
}

func (w *testWatcher) table(processes map[int]Process, conns ...Connection) {
	w.t.Helper()
	if err := w.compare(conns, func(pid int) Process { return processes[pid] }, time.Now()); err != nil {
		w.t.Fatal(err)
	}
}

func TestNewListeningPort(t *testing.T) {
	processes := map[int]Process{1: {PID: 1, Name: "sshd", Path: "/usr/sbin/sshd"}, 2: {PID: 2, Name: "x", Path: "/tmp/x"}}
	ssh := conn(StateListen, "0.0.0.0:22", "", 1)
	w := newTestWatcher(t)
	w.firstRun = true
	w.table(processes, ssh)
	w.expect()
	w.firstRun = false
	w.known = nil // 相当于重新启动监控
	w.table(processes, ssh, conn(StateListen, "127.0.0.1:9000", "", 2))
	w.expect()
	w.table(processes, ssh, conn(StateListen, "0.0.0.0:4444", "", 2))
	w.expect("出现新的监听端口")
}

func TestWebConnections(t *testing.T) {
	processes := map[int]Process{1: {PID: 1, Name: "nginx"}, 2: {PID: 2, Name: "sshd"}}
	listen := conn(StateListen, "0.0.0.0:443", "", 1)
	w := newTestWatcher(t)
	w.firstRun = true
	w.table(processes, listen)
	w.firstRun = false
	w.table(processes, listen,
		conn(StateEstablished, "10.0.0.2:443", "198.51.100.1:50000", 1), // 访客
		conn(StateEstablished, "10.0.0.2:50001", "10.0.0.9:3306", 1),    // 内网数据库
		conn(StateEstablished, "10.0.0.2:50002", "198.51.100.2:443", 2), // 与网站无关
	)
	if len(w.recent) != 0 {
		t.Errorf("不应产生信号：%v", w.recent)
	}
	w.table(processes, listen, conn(StateConnecting, "10.0.0.2:50003", "198.51.100.3:443", 1))
	w.expect() // 单独出现不算可疑
	if len(w.recent) != 1 {
		t.Errorf("应留下一个弱信号：%v", w.recent)
	}
}

func TestReverseShellConnection(t *testing.T) {
	w := newTestWatcher(t)
	w.start(100, 10, "/usr/sbin/php-fpm", "/bin/bash", "bash -i")
	w.table(nil, conn(StateEstablished, "10.0.0.2:50003", "198.51.100.3:4444", 100))
	w.expect(reasonTool, "网站启动的可疑程序连接了外部地址")
	if len(w.printed) != 2 || !strings.Contains(w.printed[1], "bash 连接 198.51.100.3:4444") {
		t.Errorf("提醒内容有误：%q", w.printed)
	}
}

func TestPort80OwnerIsRecognizedAsWeb(t *testing.T) {
	w := newTestWatcher(t)
	w.table(map[int]Process{1: {PID: 1, Name: "myserver"}, 4: {PID: 4, Name: "System"}},
		conn(StateListen, "0.0.0.0:80", "", 1), conn(StateListen, "0.0.0.0:443", "", 4))
	if !w.isWeb("/opt/myserver") || w.isWeb("System") {
		t.Errorf("网站程序识别有误：%v", w.web)
	}
}

func site(t *testing.T) (dir string, w *testWatcher) {
	t.Helper()
	dir = t.TempDir()
	write(t, filepath.Join(dir, "index.php"), "原有内容")
	w = newTestWatcher(t, dir)
	if err := w.compareSite(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	w.expect() // 第一次只建立清单
	return dir, w
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (w *testWatcher) touched(paths ...string) {
	w.t.Helper()
	for _, p := range paths {
		w.pending[p] = 0
	}
	if err := w.checkPending(time.Now()); err != nil {
		w.t.Fatal(err)
	}
}

func TestScriptChanges(t *testing.T) {
	for name, c := range map[string]struct{ path, content, want string }{
		"新脚本":    {"a.php", "x", reasonScript},
		"伪装后缀":   {"a.php.jpg", "x", reasonScript},
		"上传目录":   {"wp-content/uploads/2026/a.php", "x", "上传目录出现脚本"},
		"修改":     {"index.php", "新内容", "网站脚本被修改"},
		"内容没有变化": {"index.php", "原有内容", ""},
		"图片":     {"uploads/a.jpg", "x", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir, w := site(t)
			path := filepath.Join(dir, filepath.FromSlash(c.path))
			write(t, path, c.content)
			w.touched(path)
			if c.want == "" {
				w.expect()
			} else {
				w.expect(c.want)
			}
		})
	}
}

func TestConfigFileIsWeakSignal(t *testing.T) {
	dir, w := site(t)
	path := filepath.Join(dir, ".htaccess")
	write(t, path, "AddType application/x-httpd-php .jpg")
	w.touched(path)
	w.expect()
	w.start(100, 10, "/usr/sbin/php-fpm", "/opt/unknown", "unknown")
	w.expect("网站配置文件有变化", "网站启动了没见过的程序")
}

func TestNewDirectoryIsChecked(t *testing.T) {
	dir, w := site(t)
	write(t, filepath.Join(dir, "new", "deep", "a.php"), "x")
	w.touched(filepath.Join(dir, "new")) // 整个目录移入时，系统只通知目录本身
	w.expect(reasonScript)
}

// 删除后再放回同一个后门，仍要提醒。
func TestReappearingScriptIsReported(t *testing.T) {
	dir, w := site(t)
	sub := filepath.Join(dir, "sub")
	path := filepath.Join(sub, "a.php")
	write(t, path, "x")
	w.touched(path)
	os.RemoveAll(sub)
	w.touched(sub)
	write(t, path, "x")
	w.touched(path)
	events, _ := w.Store.Events(10)
	if len(events) != 1 || len(events[0].Records) != 2 {
		t.Errorf("应提醒两次：%+v", events)
	}
}

func TestChangesWhileStopped(t *testing.T) {
	dir, w := site(t)
	write(t, filepath.Join(dir, "a.php"), "x")
	if err := w.compareSite(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	w.expect(reasonScript)
}

func TestReleasePeriod(t *testing.T) {
	dir, w := site(t)
	if err := StartRelease(w.Store, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(dir, "a.php"), filepath.Join(dir, "uploads", "b.php")
	write(t, a, "x")
	w.touched(a)
	w.expect()
	write(t, b, "x")
	w.touched(b)
	w.expect("上传目录出现脚本") // 发布期间也不应有脚本进入上传目录
	if err := StartRelease(w.Store, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	w.touched(a)
	w.expect("上传目录出现脚本") // 发布期内的变化已写入清单，结束后不会补报
}

func TestIgnoredDirectory(t *testing.T) {
	dir, w := site(t)
	w.IgnoreDirs = []string{filepath.Join(dir, "cache")}
	inside, similar := filepath.Join(dir, "cache", "a.php"), filepath.Join(dir, "cache2", "a.php")
	write(t, inside, "x")
	write(t, similar, "x")
	w.touched(inside, filepath.Join(dir, "cache"))
	w.expect()
	w.touched(similar)
	w.expect(reasonScript)
}

func TestMaskSecrets(t *testing.T) {
	for _, s := range []string{
		"mysqldump -u root -pS3cret shop", "mysql --password=S3cret", "x --token S3cret", "MYSQL_PWD=S3cret mysql",
		`curl -H "Authorization: Bearer S3cretS3cret" x`, "curl -u admin:S3cret http://x", "curl https://u:S3cret@host/a",
		`x --password "S3cret word"`, "x api_key: S3cret",
	} {
		if got := redact.Command(s); strings.Contains(got, "S3cret") {
			t.Errorf("没有遮盖：%s → %s", s, got)
		}
	}
	for _, s := range []string{"sh -c id", "tar -pxf a.tar", "ls -p /tmp", "curl http://host:8080/a"} {
		if got := redact.Command(s); got != s {
			t.Errorf("不应改动：%s → %s", s, got)
		}
	}
}

func TestLongRunningHighLoad(t *testing.T) {
	w := newTestWatcher(t)
	me, err := FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for range busyMinutes { // 让每次统计都像是占满了一分钟
		old := me
		old.cpuTime = -time.Hour
		w.sample, w.sampled = map[int]Process{me.PID: old}, time.Now().Add(-time.Minute)
		if err := w.measure(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	found := false
	for key := range w.recent {
		found = found || strings.HasPrefix(key, "CPU|")
	}
	if !found {
		t.Errorf("应留下弱信号：%v", w.recent)
	}
}

func TestCommandPattern(t *testing.T) {
	for command, want := range map[string]string{
		"ffmpeg -i /tmp/1.mp4 out2.jpg":        "ffmpeg -i * *",
		"/bin/sh -c /tmp/x 1":                  "/bin/sh -c /tmp/x *",
		"python3 /srv/a.py 10":                 "python3 /srv/a.py *",
		`"cmd.exe" /c C:\a\b.exe 1`:            `"cmd.exe" /c C:\a\b.exe *`,
		"sh -c curl https://a.com/x?y=1 -o /b": "sh -c curl https://a.com/* -o *",
		"sh -c wget a.com/x":                   "sh -c wget a.com/x",
		"sh -c nc 192.0.2.1 4444":              "sh -c nc 192.0.2.1 *",
	} {
		if got := commandPattern(command); got != want {
			t.Errorf("%s → %s，应为 %s", command, got, want)
		}
	}
}

// 父子进程在同一秒启动、子进程排在前面时，也要认出子进程。
func TestChildListedBeforeParent(t *testing.T) {
	const base = 1 << 30 // 不会与真实进程重复的编号
	now := time.Now().Truncate(time.Second)
	w := newTestWatcher(t)
	err := w.appeared([]Process{
		{PID: base + 1, PPID: base + 2, Name: "ping", Path: "/usr/bin/ping", StartedAt: now},
		{PID: base + 2, PPID: base + 3, Name: "sh", Path: "/bin/sh", StartedAt: now},
		{PID: base + 3, PPID: 1, Name: "nginx", Path: "/usr/sbin/nginx", StartedAt: now},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	events, _ := w.Store.Events(10)
	if len(events) != 1 || len(events[0].Records) != 2 {
		t.Errorf("应记录 sh 和 ping：%+v", events)
	}
}
