package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	mergeWindow     = 5 * 60  // 相隔不超过 5 分钟的可疑记录归为一个事件
	maxEventSeconds = 60 * 60 // 单个事件最长 1 小时，避免一直合并下去
	maxEventRecords = 500     // 单个事件最多保存的记录数，其余只计数
)

// Level 表示一条记录的可疑程度。
type Level int

const (
	Normal Level = iota // 只留底
	Weak                // 单独出现不算可疑，与其他原因叠加才算
	Strong              // 直接算可疑
)

// Record 是一条监控记录。
type Record struct {
	Time   time.Time
	Level  Level
	Reason string
	Detail string
	// Key 标识这种行为。事件被确认为正常后，同样的行为不再提醒。留空表示每次都提醒。
	Key string
}

// Event 是合并后的可疑事件。
type Event struct {
	ID          int64
	First, Last time.Time
	Normal      bool // 维护者已确认为正常
	Omitted     int  // 超出上限、没有保存的记录数
	Records     []Record
}

// Add 保存一条记录，并把时间相近的可疑记录合并成一个事件。
// event 是所属事件的编号，不属于任何事件时为 0；first 表示这个原因在该事件中第一次出现。
func (s *Store) Add(r Record) (event int64, first bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()

	t := r.Time.Unix()
	if r.Level != Normal {
		if event, err = activeEvent(tx, t); err != nil {
			return 0, false, err
		}
	}
	if event == 0 {
		event, err = startEvent(tx, r)
		first = event != 0
	} else {
		first, err = joinEvent(tx, event, r)
	}
	if err != nil {
		return 0, false, err
	}
	return event, first, tx.Commit()
}

func activeEvent(tx *sql.Tx, t int64) (int64, error) {
	var id int64
	err := tx.QueryRow(`select id from events where status = 'open' and last >= ? and first between ? and ?
		order by id desc limit 1`, t-mergeWindow, t-maxEventSeconds, t+mergeWindow).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}

// startEvent 保存记录。达到可疑标准时新建事件，并把前后几分钟内零散的弱信号一起归入。
func startEvent(tx *sql.Tx, r Record) (int64, error) {
	t := r.Time.Unix()
	if err := insert(tx, r, nil); err != nil {
		return 0, err
	}
	const nearby = `event_id is null and level > 0 and time between ? and ?`
	var reasons int
	err := tx.QueryRow(`select count(distinct reason) from records where `+nearby, t-mergeWindow, t+mergeWindow).Scan(&reasons)
	if err != nil || r.Level == Normal || r.Level == Weak && reasons < 2 {
		return 0, err
	}
	res, err := tx.Exec(`insert into events (first, last)
		select min(time), max(time) from records where `+nearby, t-mergeWindow, t+mergeWindow)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(`update records set event_id = ? where `+nearby, id, t-mergeWindow, t+mergeWindow)
	return id, err
}

func joinEvent(tx *sql.Tx, event int64, r Record) (first bool, err error) {
	var total, same int
	err = tx.QueryRow(`select count(*), count(case when reason = ? then 1 end) from records where event_id = ?`,
		r.Reason, event).Scan(&total, &same)
	if err != nil {
		return false, err
	}
	omitted := 0
	if same > 0 && total >= maxEventRecords {
		omitted = 1
	} else if err := insert(tx, r, event); err != nil {
		return false, err
	}
	t := r.Time.Unix()
	_, err = tx.Exec(`update events set first = min(first, ?), last = max(last, ?), omitted = omitted + ? where id = ?`,
		t, t, omitted, event)
	return same == 0, err
}

func insert(tx *sql.Tx, r Record, event any) error {
	_, err := tx.Exec(`insert into records (time, level, reason, detail, key, event_id) values (?, ?, ?, ?, ?, ?)`,
		r.Time.Unix(), r.Level, r.Reason, r.Detail, r.Key, event)
	return err
}

// MarkNormal 把事件确认为正常，并记住其中的行为。
// 其他事件如果只包含已确认的行为，也一并确认。
func (s *Store) MarkNormal(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`update events set status = 'normal' where id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("没有编号为 %d 的事件", id)
	}
	if _, err := tx.Exec(`insert or ignore into seen select key from records where event_id = ? and key != ''`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`update events set status = 'normal' where status = 'open' and not exists
		(select 1 from records where event_id = events.id and key not in (select key from seen))`); err != nil {
		return err
	}
	return tx.Commit()
}

// Reasons 返回事件包含的原因，按出现顺序排列，不重复。
func (e Event) Reasons() []string {
	var reasons []string
	for _, r := range e.Records {
		if !slices.Contains(reasons, r.Reason) {
			reasons = append(reasons, r.Reason)
		}
	}
	return reasons
}
