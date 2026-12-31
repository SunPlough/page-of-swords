// Package store 把筛选后的监控记录存进本机的 SQLite。
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // 纯 Go 实现，不需要 cgo
)

const (
	recordDays = 30
	eventDays  = 180
	maxBytes   = 200 << 20
)

const schema = `
create table if not exists events (
	id integer primary key,
	first integer not null,
	last integer not null,
	status text not null default 'open',
	omitted integer not null default 0
);
create table if not exists records (
	id integer primary key,
	time integer not null,
	level integer not null,
	reason text not null,
	detail text not null,
	key text not null,
	event_id integer references events(id) on delete cascade
);
create index if not exists records_time on records(time);
create index if not exists records_event on records(event_id);
create table if not exists seen (key text primary key) without rowid;
create table if not exists files (
	path text primary key,
	size integer not null,
	mtime integer not null,
	hash text not null
) without rowid;
create table if not exists logins (
	hour integer not null,
	ip text not null,
	user text not null,
	ok integer not null,
	count integer not null,
	primary key (hour, ip, user, ok)
) without rowid;
create table if not exists state (name text primary key, value text not null) without rowid;
`

// Store 是监控数据库，可以被多个程序同时打开。
type Store struct {
	db *sql.DB
}

// Open 打开 dir 目录下的数据库，不存在则创建。
func Open(dir string) (*Store, error) {
	if err := makePrivateDir(dir); err != nil {
		return nil, fmt.Errorf("创建数据目录失败：%w", err)
	}
	// auto_vacuum 只有在建表之前设置才有效，因此放在最前面。
	db, err := sql.Open("sqlite", filepath.Join(dir, "events.db")+
		"?_pragma=busy_timeout(5000)&_pragma=auto_vacuum(incremental)&_pragma=journal_mode(wal)"+
		"&_pragma=synchronous(normal)&_pragma=foreign_keys(on)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("打开数据库失败：%w", err)
	}
	return &Store{db}, nil
}

// Close 关闭数据库。
func (s *Store) Close() error { return s.db.Close() }

// State 读取一项运行状态，没有则返回空字符串。
func (s *Store) State(name string) (string, error) {
	var value string
	err := s.db.QueryRow(`select value from state where name = ?`, name).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// SetState 保存一项运行状态。
func (s *Store) SetState(name, value string) error {
	_, err := s.db.Exec(`insert into state values (?, ?) on conflict do update set value = excluded.value`, name, value)
	return err
}

// Seen 判断一种行为是否已经记为正常。
func (s *Store) Seen(key string) (bool, error) {
	var n int
	err := s.db.QueryRow(`select count(*) from seen where key = ?`, key).Scan(&n)
	return n > 0, err
}

// Learn 把一种行为记为正常。
func (s *Store) Learn(key string) error {
	_, err := s.db.Exec(`insert or ignore into seen values (?)`, key)
	return err
}

// CountLogin 累计登录次数。登录失败不区分用户名，避免爆破时产生大量记录。
func (s *Store) CountLogin(t time.Time, ip, user string, ok bool) error {
	if !ok {
		user = ""
	}
	_, err := s.db.Exec(`insert into logins values (?, ?, ?, ?, 1) on conflict do update set count = count + 1`,
		t.Truncate(time.Hour).Unix(), ip, user, ok)
	return err
}

// Clean 删除过期记录。数据库过大时，再从最旧的普通记录删起。
func (s *Store) Clean(now time.Time) error {
	recordLimit := now.AddDate(0, 0, -recordDays).Unix()
	for _, q := range []struct {
		sql    string
		before int64
	}{
		{`delete from records where event_id is null and time < ?`, recordLimit},
		{`delete from logins where hour < ?`, recordLimit},
		{`delete from events where last < ?`, now.AddDate(0, 0, -eventDays).Unix()},
	} {
		if _, err := s.db.Exec(q.sql, q.before); err != nil {
			return err
		}
	}
	if err := s.shrink(maxBytes); err != nil {
		return err
	}
	_, err := s.db.Exec(`pragma incremental_vacuum`)
	return err
}

func (s *Store) shrink(limit int64) error {
	for {
		var used int64
		err := s.db.QueryRow(`select (p.page_count - f.freelist_count) * z.page_size
			from pragma_page_count p, pragma_freelist_count f, pragma_page_size z`).Scan(&used)
		if err != nil || used <= limit {
			return err
		}
		res, err := s.db.Exec(`delete from records where id in
			(select id from records where event_id is null order by id limit 1000)`)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err // 剩下的都属于可疑事件，不为了腾空间而删除
		}
	}
}
