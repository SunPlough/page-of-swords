package store

import (
	"fmt"
	"time"
)

// Events 返回最近的事件，最新的在前。
func (s *Store) Events(limit int) ([]Event, error) {
	return s.events(`order by id desc limit ?`, limit)
}

// Event 返回一个事件。
func (s *Store) Event(id int64) (Event, error) {
	events, err := s.events(`where id = ?`, id)
	if err != nil {
		return Event{}, err
	}
	if len(events) == 0 {
		return Event{}, fmt.Errorf("没有编号为 %d 的事件", id)
	}
	return events[0], nil
}

func (s *Store) events(clause string, arg any) ([]Event, error) {
	rows, err := s.db.Query(`select id, first, last, status = 'normal', omitted from events `+clause, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var e Event
		var first, last int64
		if err := rows.Scan(&e.ID, &first, &last, &e.Normal, &e.Omitted); err != nil {
			return nil, err
		}
		e.First, e.Last = time.Unix(first, 0), time.Unix(last, 0)
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close() // 只有一个连接，先释放才能继续查询
	for i := range events {
		if events[i].Records, err = s.records(events[i].ID); err != nil {
			return nil, err
		}
	}
	return events, nil
}

func (s *Store) records(event int64) ([]Record, error) {
	rows, err := s.db.Query(`select time, level, reason, detail, key from records where event_id = ? order by time, id`, event)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []Record
	for rows.Next() {
		var r Record
		var t int64
		if err := rows.Scan(&t, &r.Level, &r.Reason, &r.Detail, &r.Key); err != nil {
			return nil, err
		}
		r.Time = time.Unix(t, 0)
		records = append(records, r)
	}
	return records, rows.Err()
}
