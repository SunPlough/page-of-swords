package autorepair

import (
	"context"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

// judgeHostFile 核实网站目录以外的文件。这里什么软件都有，误判的影响更大，
// 所以只有来历不明的程序，并且由可疑的自启动项运行时，才算证据充足。
func (r *Repairer) judgeHostFile(ctx context.Context, f investigate.File) (verdict, error) {
	switch {
	case len(f.Signs) > 0:
		return unsure("含有网页后门特征（%s），但位于网站目录之外", strings.Join(f.Signs, "、")), nil
	case !f.Program:
		return unsure("位于网站目录之外，不是可执行程序，本机没有找到恶意的证据"), nil
	case f.Origin.Status != investigate.OriginNone:
		return unsure("程序的来源%s：%s", f.Origin.Status, f.Origin.Detail), nil
	}
	item, kept, err := r.launcher(ctx, f.Path)
	switch {
	case err != nil:
		return unsure("程序%s，但读不到自启动项，无法进一步核实", f.Origin.Detail), nil
	case kept:
		return unsure("程序%s，但维护者保留了运行它的自启动项 %s", f.Origin.Detail, item.Name), nil
	case item.ID == "":
		return unsure("程序%s，但没有可疑的自启动项运行它", f.Origin.Detail), nil
	}
	return confirmed("程序%s，并且由可疑的自启动项 %s 运行（%s）", f.Origin.Detail, item.Name, strings.Join(item.Signs(), "、")), nil
}

// launcher 查找运行 path 的可疑自启动项，包括之前已经停用的。kept 表示维护者拒绝或撤销过停用。
func (r *Repairer) launcher(ctx context.Context, path string) (item investigate.Autostart, kept bool, err error) {
	matches := func(a investigate.Autostart) bool { return len(a.Signs()) > 0 && a.Runs(path) }
	actions, err := r.Responder.Actions()
	if err != nil {
		return item, false, err
	}
	for _, a := range actions {
		if a.Autostart == nil || !matches(a.Autostart.Autostart) {
			continue
		}
		switch a.Status {
		case respond.StatusRejected, respond.StatusUndone:
			return a.Autostart.Autostart, true, nil
		case respond.StatusDone:
			item = a.Autostart.Autostart
		}
	}
	if item.ID != "" {
		return item, false, nil
	}
	list, _, err := investigate.Autostarts(ctx)
	for _, a := range list {
		if matches(a) {
			return a, false, nil
		}
	}
	return item, false, err
}
