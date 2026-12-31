package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/store"
)

const shownEvents = 20

// events 列出最近的可疑事件；写了编号时显示该事件的详细经过。
func events(configPath string, args []string) error {
	_, s, err := openStore(configPath)
	if err != nil {
		return err
	}
	defer s.Close()
	if len(args) > 0 {
		return showEvent(s, args)
	}
	list, err := s.Events(shownEvents)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "还没有可疑事件。")
	}
	for _, e := range list {
		fmt.Fprintln(stdout, summary(e))
	}
	return nil
}

func showEvent(s *store.Store, args []string) error {
	id, err := eventID(args)
	if err != nil {
		return err
	}
	e, err := s.Event(id)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, summary(e))
	for _, r := range e.Records {
		fmt.Fprintf(stdout, "  %s  %s\n    %s\n", r.Time.Format(time.DateTime), r.Reason, r.Detail)
	}
	if e.Omitted > 0 {
		fmt.Fprintf(stdout, "  另有 %d 条记录没有保存\n", e.Omitted)
	}
	return nil
}

func summary(e store.Event) string {
	status := "可疑"
	if e.Normal {
		status = "已确认正常"
	}
	return fmt.Sprintf("%d  %s  %s  %s（%d 条记录）",
		e.ID, e.First.Format(time.DateTime), status, strings.Join(e.Reasons(), "、"), len(e.Records)+e.Omitted)
}

func eventID(args []string) (int64, error) {
	if len(args) == 1 {
		if id, err := strconv.ParseInt(args[0], 10, 64); err == nil {
			return id, nil
		}
	}
	return 0, errors.New("请写上一个事件编号，运行 page-of-swords events 查看")
}
