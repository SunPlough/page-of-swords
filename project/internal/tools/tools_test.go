package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SunPlough/page-of-swords/project/internal/alert"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

type fakeProposer struct{ requests []respond.Request }

func (f *fakeProposer) Propose(_ context.Context, req respond.Request) (respond.Action, error) {
	f.requests = append(f.requests, req)
	return respond.Action{ID: 7, Status: respond.StatusPending, Evidence: "证据不足"}, nil
}

func TestToolList(t *testing.T) {
	var notified []alert.Alert
	log := alert.NewLog(t.TempDir())
	proposer := &fakeProposer{}
	list := New(Deps{
		SiteDirs:   []string{t.TempDir()},
		AccessLogs: []string{t.TempDir()},
		Alerts:     log,
		Notify:     func(a alert.Alert) { notified = append(notified, a) },
		Proposer:   proposer,
	})
	for _, d := range list.Definitions() {
		if !json.Valid(d.Function.Parameters) || d.Function.Description == "" {
			t.Errorf("%s 的说明有误", d.Function.Name)
		}
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "new.exe"), []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, args, want, wantErr string }{
		{"list_processes", ``, `"items":[{`, ""},
		{"list_connections", `{}`, `"items":[`, ""},
		{"list_recent_scripts", `{"hours":24}`, `{"items":[]}`, ""},
		{"list_recent_scripts", `{"hours":0}`, "", "hours"},
		{"list_recent_scripts", `{"hours":"24"}`, "", "参数有误"},
		{"list_processes", `{"cmd":"rm -rf /"}`, "", "参数有误"},
		{"raise_alert", `{"level":"严重","title":"t","detail":"d"}`, "已报警", ""},
		{"raise_alert", `{"level":"high","title":"t","detail":"d"}`, "", "level"},
		{"inspect_file", `{"path":"a.php"}`, "", "完整路径"},
		{"list_files", `{"path":"` + filepath.ToSlash(dir) + `"}`, `{"items":[{"name":"new.exe","size":2,`, ""},
		{"list_sensitive_files", `{}`, `{"items":[]}`, ""},
		{"query_access_log", `{"hours":24,"path":"/a.php"}`, `"requests":[]`, ""},
		{"quarantine_file", `{"target":"/x","reason":"r"}`, `"status":"等待确认"`, ""},
		{"block_ip", `{"target":"203.0.113.9","reason":"r"}`, "证据不足", ""},
		{"kill_process", `{"target":"5","reason":" "}`, "", "reason"},
	} {
		tool, ok := list.Find(tc.name)
		if !ok {
			t.Fatalf("没有工具 %s", tc.name)
		}
		got, err := tool.Run(t.Context(), tc.args)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s(%s): 错误为 %v，应包含 %q", tc.name, tc.args, err, tc.wantErr)
			}
			continue
		}
		if err != nil || !strings.Contains(got, tc.want) {
			t.Errorf("%s(%s): got %.200s, %v", tc.name, tc.args, got, err)
		}
	}
	if saved, err := log.Recent(10); err != nil || len(saved) != 1 || len(notified) != 1 {
		t.Errorf("报警应保存并通知一次：%v，%v，%v", saved, notified, err)
	}
	if len(proposer.requests) != 2 || proposer.requests[1] != (respond.Request{Kind: "block_ip", Target: "203.0.113.9", Reason: "r"}) {
		t.Errorf("提交的申请有误：%+v", proposer.requests)
	}
}

func TestRecentScriptsWithoutSiteDirs(t *testing.T) {
	tool, _ := New(Deps{}).Find("list_recent_scripts")
	if _, err := tool.Run(t.Context(), `{"hours":1}`); err == nil || !strings.Contains(err.Error(), "site_dirs") {
		t.Errorf("got %v", err)
	}
}

func TestEveryRepairHasTool(t *testing.T) {
	list := New(Deps{})
	for _, kind := range respond.Kinds {
		if tool, ok := list.Find(kind); !ok || tool.Kind != KindRespond {
			t.Errorf("%s 没有对应的工具", kind)
		}
	}
}
