package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var base = time.Unix(1_800_000_000, 0)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func add(t *testing.T, s *Store, after time.Duration, level Level, reason, key string) (int64, bool) {
	t.Helper()
	id, first, err := s.Add(Record{Time: base.Add(after), Level: level, Reason: reason, Detail: "d", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return id, first
}

func event(t *testing.T, s *Store, id int64) Event {
	t.Helper()
	e, err := s.Event(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestStrongRecordsMergeWithinWindow(t *testing.T) {
	s := open(t)
	a, first := add(t, s, 0, Strong, "命令行", "a")
	if a == 0 || !first {
		t.Fatalf("强信号应立即成为事件：%d %v", a, first)
	}
	if b, first := add(t, s, 4*time.Minute, Strong, "命令行", "b"); b != a || first {
		t.Errorf("4 分钟后应并入同一事件：%d %v", b, first)
	}
	if b, first := add(t, s, 8*time.Minute, Strong, "新脚本", ""); b != a || !first {
		t.Errorf("新的原因应标为首次出现：%d %v", b, first)
	}
	if b, _ := add(t, s, 14*time.Minute, Strong, "命令行", "a"); b == a {
		t.Error("超过 5 分钟应另起事件")
	}
	e := event(t, s, a)
	if len(e.Records) != 3 || !e.First.Equal(base) || !e.Last.Equal(base.Add(8*time.Minute)) {
		t.Errorf("事件内容有误：%+v", e)
	}
}

func TestWeakRecordsNeedTwoReasons(t *testing.T) {
	s := open(t)
	add(t, s, 0, Normal, "留底", "n")
	if id, _ := add(t, s, 0, Weak, "新地址", "a"); id != 0 {
		t.Error("单个弱信号不应成为事件")
	}
	if id, _ := add(t, s, time.Minute, Weak, "新地址", "b"); id != 0 {
		t.Error("同一原因重复出现不应成为事件")
	}
	if id, _ := add(t, s, 10*time.Minute, Weak, "改配置", ""); id != 0 {
		t.Error("相隔太久不应叠加")
	}
	id, _ := add(t, s, 11*time.Minute, Weak, "新地址", "c")
	if id == 0 {
		t.Fatal("两种弱信号叠加应成为事件")
	}
	if n := len(event(t, s, id).Records); n != 2 {
		t.Errorf("事件应含 2 条记录，实际 %d", n)
	}
}

func TestStrongRecordPullsInNearbyWeak(t *testing.T) {
	s := open(t)
	add(t, s, 0, Weak, "改配置", "")
	id, _ := add(t, s, time.Minute, Strong, "命令行", "a")
	if e := event(t, s, id); len(e.Records) != 2 || !e.First.Equal(base) {
		t.Errorf("应带上之前的弱信号：%+v", e)
	}
}

func TestEventIsBounded(t *testing.T) {
	s := open(t)
	var id int64
	for range maxEventRecords + 3 {
		id, _ = add(t, s, 0, Strong, "命令行", "a")
	}
	if e := event(t, s, id); len(e.Records) != maxEventRecords || e.Omitted != 3 {
		t.Errorf("记录 %d 条，省略 %d 条", len(e.Records), e.Omitted)
	}
	if _, first := add(t, s, 0, Strong, "新端口", "b"); !first {
		t.Error("超出上限后，新的原因仍应保存")
	}
}

func TestMarkNormal(t *testing.T) {
	s := open(t)
	a, _ := add(t, s, 0, Strong, "命令行", "k")
	b, _ := add(t, s, time.Hour, Strong, "命令行", "k")
	c, _ := add(t, s, 2*time.Hour, Strong, "新脚本", "")
	if err := s.MarkNormal(a); err != nil {
		t.Fatal(err)
	}
	if seen, _ := s.Seen("k"); !seen {
		t.Error("应记住已确认的行为")
	}
	if !event(t, s, b).Normal {
		t.Error("只含已确认行为的事件应一并确认")
	}
	if event(t, s, c).Normal {
		t.Error("没有 Key 的事件不能自动确认")
	}
	if d, _ := add(t, s, time.Minute, Strong, "命令行", "z"); d == a {
		t.Error("不应并入已确认的事件")
	}
	if err := s.MarkNormal(999); err == nil {
		t.Error("编号不存在应报错")
	}
}

func TestClean(t *testing.T) {
	s := open(t)
	add(t, s, 0, Normal, "留底", "")
	id, _ := add(t, s, 0, Strong, "命令行", "a")
	if err := s.CountLogin(base, "192.0.2.1", "root", false); err != nil {
		t.Fatal(err)
	}
	count := func(table string) (n int) {
		if err := s.db.QueryRow(`select count(*) from ` + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	s.Clean(base.AddDate(0, 0, 31))
	if count("records") != 1 || count("logins") != 0 || count("events") != 1 {
		t.Errorf("30 天后应只留下事件 %d", id)
	}
	s.Clean(base.AddDate(0, 0, 181))
	if count("records") != 0 || count("events") != 0 {
		t.Error("180 天后事件也应删除")
	}
}

func TestShrinkKeepsEvents(t *testing.T) {
	s := open(t)
	id, _ := add(t, s, 0, Strong, "命令行", "a")
	for i := range 3000 {
		if _, _, err := s.Add(Record{Time: base, Reason: "留底", Detail: strings.Repeat("x", 500), Key: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.shrink(0); err != nil {
		t.Fatal(err)
	}
	var n int
	s.db.QueryRow(`select count(*) from records`).Scan(&n)
	if n != 1 || len(event(t, s, id).Records) != 1 {
		t.Errorf("应只剩事件记录，实际 %d 条", n)
	}
}

func TestLoginFailuresAreMerged(t *testing.T) {
	s := open(t)
	for _, user := range []string{"root", "admin", "test"} {
		if err := s.CountLogin(base, "192.0.2.1", user, false); err != nil {
			t.Fatal(err)
		}
	}
	var rows, total int
	s.db.QueryRow(`select count(*), sum(count) from logins`).Scan(&rows, &total)
	if rows != 1 || total != 3 {
		t.Errorf("应合并为 1 行共 3 次，实际 %d 行 %d 次", rows, total)
	}
}

func TestReopenKeepsData(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "含空格 的目录")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetState("cursor", "42"); err != nil {
		t.Fatal(err)
	}
	other, err := Open(dir) // 查看事件时，监控程序可能正在写入
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	s.Close()
	if v, err := other.State("cursor"); v != "42" || err != nil {
		t.Errorf("got %q %v", v, err)
	}
}

func TestDeleteFilesInDirectory(t *testing.T) {
	s := open(t)
	path := func(parts ...string) string {
		return filepath.Join(append([]string{t.TempDir()[:3], "site"}, parts...)...)
	}
	for _, p := range []string{path("a.php"), path("dir", "b.php"), path("dir", "deep", "c.php"), path("dir2", "d.php"), path("dir-x.php")} {
		if err := s.SetFile(p, File{Hash: "h"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteFiles(path("dir")); err != nil {
		t.Fatal(err)
	}
	left, err := s.FilePaths(path())
	if err != nil || len(left) != 3 {
		t.Errorf("应只删除 dir 中的 2 个文件，剩余 %v %v", left, err)
	}
	if f, ok, err := s.File(path("a.php")); !ok || f.Hash != "h" || err != nil {
		t.Errorf("got %+v %v %v", f, ok, err)
	}
}
