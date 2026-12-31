package respond

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"time"
)

// Options 是处置的设置。
type Options struct {
	SiteDirs []string
	DataDir  string
	// TrustedIPs 是不会封禁的地址，例如 CDN 节点和办公室出口。
	TrustedIPs []netip.Prefix
}

// Responder 接收处置申请，并在批准后执行。
type Responder struct {
	Options
	quarantineDir string
	store         store
	handlers      map[string]handler
	firewall      firewall
	mu            sync.Mutex // 同一时间只进行一项处置
}

// handler 实现一种处置。
type handler struct {
	// prepare 检查申请并填写处置对象，不修改系统。
	prepare func(ctx context.Context, target string) (Action, error)
	// execute 执行处置，可以在 a 中补充信息。执行前要重新检查对象，因为申请之后情况可能已经变化。
	execute func(ctx context.Context, a *Action) (result string, err error)
	// undo 撤销处置，留空表示无法撤销。
	undo func(ctx context.Context, a Action) (result string, err error)
}

// New 创建 Responder。隔离区在 DataDir 中，不能位于网站目录内，否则隔离的文件仍可能被访问。
func New(o Options) (*Responder, error) {
	dataDir, err := filepath.Abs(o.DataDir)
	if err != nil {
		return nil, fmt.Errorf("数据目录有误：%w", err)
	}
	for _, dir := range o.SiteDirs {
		if rel, err := filepath.Rel(resolve(dir), resolve(dataDir)); err == nil && filepath.IsLocal(rel) {
			return nil, fmt.Errorf("agent.data_dir 不能放在网站目录 %s 中", dir)
		}
	}
	r := &Responder{
		Options:       o,
		quarantineDir: filepath.Join(dataDir, "quarantine"),
		store:         store{filepath.Join(dataDir, "actions")},
		firewall:      systemFirewall{},
	}
	r.handlers = map[string]handler{
		QuarantineFile:   {r.prepareQuarantine, r.quarantine, r.restore},
		BlockIP:          {r.prepareBlock, r.block, r.unblock},
		ClosePort:        {r.preparePort, r.closePort, r.openPort},
		DisableAutostart: {prepareAutostart, disableAutostart, enableAutostart},
		KillProcess:      {prepareKill, kill, nil},
	}
	return r, nil
}

// resolve 还原路径中的链接，路径还不存在时原样返回。
func resolve(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

// Actions 返回全部处置，按编号从小到大排列。
func (r *Responder) Actions() ([]Action, error) { return r.store.list() }

// Action 返回指定编号的处置。
func (r *Responder) Action(id int) (Action, error) { return r.store.load(id) }

// Prepare 检查申请并填写处置对象，不保存也不执行。
// 同一对象正在等待确认，或已被维护者拒绝、撤销过时，不接受重复的申请。
func (r *Responder) Prepare(ctx context.Context, req Request) (Action, error) {
	h, ok := r.handlers[req.Kind]
	if !ok {
		return Action{}, fmt.Errorf("不支持的处置 %q", req.Kind)
	}
	a, err := h.prepare(ctx, req.Target)
	if err != nil {
		return Action{}, err
	}
	a.Kind, a.Reason = req.Kind, req.Reason
	list, err := r.store.list()
	if err != nil {
		return Action{}, err
	}
	for _, old := range list {
		if !old.sameTarget(a) {
			continue
		}
		switch old.Status {
		case StatusPending:
			return Action{}, fmt.Errorf("同样的申请 %d 正在等待确认", old.ID)
		case StatusRejected, StatusUndone:
			return Action{}, fmt.Errorf("维护者已经拒绝或撤销过同样的申请 %d", old.ID)
		case StatusDone:
			if a.Kind == BlockIP || a.Kind == ClosePort {
				return Action{}, fmt.Errorf("同样的处置 %d 已经生效", old.ID)
			}
		}
	}
	return a, nil
}

// Submit 保存 Prepare 得到的申请，等待批准。
func (r *Responder) Submit(a Action) (Action, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a.Status, a.CreatedAt = StatusPending, time.Now()
	return r.store.create(a)
}

// Approve 执行等待确认的处置，by 是批准人。
func (r *Responder) Approve(ctx context.Context, id int, by string) (Action, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, err := r.decide(id, StatusPending, by)
	if err != nil {
		return Action{}, err
	}
	ctx = context.WithoutCancel(ctx) // 执行到一半不能中断
	a.Result, err = r.handlers[a.Kind].execute(ctx, &a)
	a.Status = StatusDone
	if err != nil {
		a.Status, a.Result = StatusFailed, err.Error()
	}
	return a, errors.Join(err, r.store.save(a))
}

// Reject 拒绝等待确认的处置。
func (r *Responder) Reject(id int, by string) (Action, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, err := r.decide(id, StatusPending, by)
	if err != nil {
		return Action{}, err
	}
	a.Status = StatusRejected
	return a, r.store.save(a)
}

// Undo 撤销已执行的处置。
func (r *Responder) Undo(ctx context.Context, id int, by string) (Action, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.undo(ctx, id, by, StatusUndone)
}

func (r *Responder) undo(ctx context.Context, id int, by, status string) (Action, error) {
	a, err := r.decide(id, StatusDone, by)
	if err != nil {
		return Action{}, err
	}
	h := r.handlers[a.Kind]
	if h.undo == nil {
		return Action{}, errors.New("这种处置无法撤销")
	}
	if a.Result, err = h.undo(context.WithoutCancel(ctx), a); err != nil {
		return Action{}, err
	}
	a.Status = status
	return a, r.store.save(a)
}

// decide 读取处于指定状态的处置，并填上决定人和时间。
func (r *Responder) decide(id int, status, by string) (Action, error) {
	a, err := r.store.load(id)
	if err != nil {
		return Action{}, err
	}
	if a.Status != status {
		return Action{}, fmt.Errorf("处置 %d %s，不能这样操作", id, a.StatusName())
	}
	a.DecidedAt, a.DecidedBy = time.Now(), by
	return a, nil
}
