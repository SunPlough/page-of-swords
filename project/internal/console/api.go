package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/respond"
	"github.com/SunPlough/page-of-swords/project/internal/service"
)

// operator 是在控制台确认处置时记录的批准人。
const operator = "控制台"

type api struct {
	svc *service.Service
}

func (a api) register(mux *http.ServeMux) {
	handle := func(pattern string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			result, err := f(r)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				result = map[string]string{"error": err.Error()}
			}
			json.NewEncoder(w).Encode(result)
		})
	}
	handle("GET /api/state", func(*http.Request) (any, error) { return a.state() })
	handle("GET /api/settings", func(*http.Request) (any, error) { return a.settings(), nil })
	handle("PUT /api/settings", a.change)
	handle("POST /api/check", func(*http.Request) (any, error) { return nil, a.svc.CheckNow() })
	handle("POST /api/actions/{id}/{verb}", a.decide)
	handle("POST /api/events/{id}/ok", a.markNormal)
	handle("POST /api/feishu/alert", a.sendAlert)
	handle("POST /api/feishu/test", func(r *http.Request) (any, error) { return nil, a.svc.TestFeishu(r.Context()) })
}

// settings 附上全部的处置种类，供界面显示选项。
func (a api) settings() any {
	type kind struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		CanUndo bool   `json:"can_undo"`
	}
	var kinds []kind
	for _, k := range respond.Kinds {
		kinds = append(kinds, kind{k, respond.KindName(k), respond.Action{Kind: k}.CanUndo()})
	}
	return struct {
		service.Settings
		Kinds []kind `json:"kinds"`
	}{a.svc.Settings(), kinds}
}

func (a api) change(r *http.Request) (any, error) {
	var c service.Change
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("设置格式有误：%w", err)
	}
	return nil, a.svc.Change(c)
}

func (a api) decide(r *http.Request) (any, error) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		return nil, fmt.Errorf("处置编号有误")
	}
	responder := a.svc.Parts().Responder
	switch r.PathValue("verb") {
	case "approve":
		_, err = responder.Approve(r.Context(), id, operator)
	case "reject":
		_, err = responder.Reject(id, operator)
	case "undo":
		_, err = responder.Undo(r.Context(), id, operator)
	default:
		err = fmt.Errorf("不支持的操作")
	}
	return nil, err
}

func (a api) sendAlert(r *http.Request) (any, error) {
	var in struct {
		Time time.Time `json:"time"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return nil, fmt.Errorf("报警时间有误")
	}
	return nil, a.svc.SendAlert(r.Context(), in.Time)
}

func (a api) markNormal(r *http.Request) (any, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("事件编号有误")
	}
	s, err := a.svc.Parts().OpenStore()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return nil, s.MarkNormal(id)
}
