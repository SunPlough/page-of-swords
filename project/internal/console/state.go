package console

import (
	"slices"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/alert"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
	"github.com/SunPlough/page-of-swords/project/internal/service"
)

// 界面上显示的条数。
const (
	shownActions = 30
	shownEvents  = 30
)

type state struct {
	Ready    bool          `json:"ready"`
	Checking bool          `json:"checking"`
	Trigger  string        `json:"trigger,omitempty"`
	Finished time.Time     `json:"finished,omitzero"`
	Next     time.Time     `json:"next,omitzero"`
	Summary  string        `json:"summary,omitempty"`
	Error    string        `json:"error,omitempty"`
	NoSite   bool          `json:"no_site"`
	Feishu   bool          `json:"feishu"`
	Alerts   []alert.Alert `json:"alerts"`
	Actions  []actionView  `json:"actions"`
	// Monitored 为 false 表示常驻监控从未运行，此时没有事件不代表平安无事。
	Monitored bool        `json:"monitored"`
	Events    []eventView `json:"events"`
}

type actionView struct {
	ID       int       `json:"id"`
	Kind     string    `json:"kind"`
	Status   string    `json:"status"`
	State    string    `json:"state"`
	Target   string    `json:"target"`
	Details  []string  `json:"details"`
	Impact   string    `json:"impact"`
	Reason   string    `json:"reason"`
	Evidence string    `json:"evidence"`
	Result   string    `json:"result"`
	By       string    `json:"by"`
	Time     time.Time `json:"time"`
	CanUndo  bool      `json:"can_undo"`
}

// eventView 含有命令行，只在本机显示，不发送给模型和飞书。
type eventView struct {
	ID      int64        `json:"id"`
	Time    time.Time    `json:"time"`
	Reasons string       `json:"reasons"`
	Normal  bool         `json:"normal"`
	Omitted int          `json:"omitted"`
	Records []recordView `json:"records"`
}

type recordView struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason"`
	Detail string    `json:"detail"`
}

func (a api) state() (state, error) {
	parts, status := a.svc.Parts(), a.svc.Status()
	last := status.Last
	s := state{
		Ready: status.Ready, Checking: status.Ready && !last.Start.IsZero() && last.End.IsZero(), Trigger: last.Trigger,
		Finished: last.End, Next: status.Next, Summary: last.Summary, NoSite: len(parts.Config.Agent.SiteDirs) == 0,
		Feishu: parts.Bot != nil, Actions: []actionView{}, Monitored: parts.Monitored(), Events: []eventView{},
	}
	if last.Err != nil {
		s.Error = last.Err.Error()
	}
	alerts, err := parts.Alerts.Recent(service.ShownAlerts)
	if err != nil {
		return state{}, err
	}
	s.Alerts = append([]alert.Alert{}, alerts...)
	slices.Reverse(s.Alerts)
	actions, err := parts.Responder.Actions()
	if err != nil {
		return state{}, err
	}
	slices.Reverse(actions)
	for i, act := range actions {
		if i < shownActions || act.Status == respond.StatusPending { // 等待确认的必须全部显示
			s.Actions = append(s.Actions, viewAction(act))
		}
	}
	if s.Monitored {
		if s.Events, err = events(parts); err != nil {
			return state{}, err
		}
	}
	return s, nil
}

func viewAction(a respond.Action) actionView {
	v := actionView{
		ID: a.ID, Kind: a.KindName(), Status: a.Status, State: a.StatusName(), Target: a.Target(), Details: a.Details(), Impact: a.Impact(),
		Reason: a.Reason, Evidence: a.Evidence, Result: a.Result, By: a.DecidedBy, Time: a.DecidedAt, CanUndo: a.CanUndo(),
	}
	if v.Time.IsZero() {
		v.Time = a.CreatedAt
	}
	return v
}

func events(parts *service.Parts) ([]eventView, error) {
	s, err := parts.OpenStore()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	list, err := s.Events(shownEvents)
	if err != nil {
		return nil, err
	}
	views := []eventView{}
	for _, e := range list {
		v := eventView{ID: e.ID, Time: e.First, Reasons: strings.Join(e.Reasons(), "、"), Normal: e.Normal, Omitted: e.Omitted}
		for _, r := range e.Records {
			v.Records = append(v.Records, recordView{r.Time, r.Reason, r.Detail})
		}
		views = append(views, v)
	}
	return views, nil
}
