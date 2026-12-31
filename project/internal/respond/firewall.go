package respond

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// rule 是一条防火墙规则，IP 和 Port 只填一个。
type rule struct {
	id   int
	ip   netip.Addr
	port uint16
	// until 是解封时间，只用于 IP。
	until time.Time
}

// firewall 是系统的防火墙。active 是修改之后应当生效的全部规则。
type firewall interface {
	add(ctx context.Context, r rule, active []rule) error
	remove(ctx context.Context, r rule, active []rule) error
	// restore 在启动时恢复规则，因为有的防火墙重启后会清空。
	restore(ctx context.Context, active []rule) error
}

func (a Action) rule() (rule, bool) {
	switch {
	case a.Address != nil:
		return rule{id: a.ID, ip: a.Address.IP, until: a.Address.Until}, true
	case a.Port != nil:
		return rule{id: a.ID, port: a.Port.Port}, true
	}
	return rule{}, false
}

// activeRules 返回正在生效的规则，不含编号为 except 的处置。
func (r *Responder) activeRules(except int) ([]rule, error) {
	list, err := r.store.list()
	if err != nil {
		return nil, err
	}
	var rules []rule
	for _, a := range list {
		if rule, ok := a.rule(); ok && a.Status == StatusDone && a.ID != except {
			rules = append(rules, rule)
		}
	}
	return rules, nil
}

func (r *Responder) addRule(ctx context.Context, a Action) error {
	active, err := r.activeRules(a.ID)
	if err != nil {
		return err
	}
	added, _ := a.rule()
	return r.firewall.add(ctx, added, append(active, added))
}

func (r *Responder) removeRule(ctx context.Context, a Action) error {
	active, err := r.activeRules(a.ID)
	if err != nil {
		return err
	}
	removed, _ := a.rule()
	return r.firewall.remove(ctx, removed, active)
}

// RestoreFirewall 恢复重启前生效的规则，在启动时调用。
func (r *Responder) RestoreFirewall(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	active, err := r.activeRules(0)
	if err != nil || len(active) == 0 {
		return err
	}
	return r.firewall.restore(ctx, active)
}

// Expire 解除到期的封禁，返回解除的处置。
func (r *Responder) Expire(ctx context.Context, now time.Time) ([]Action, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list, err := r.store.list()
	if err != nil {
		return nil, err
	}
	var expired []Action
	for _, a := range list {
		if a.Status != StatusDone || a.Address == nil || now.Before(a.Address.Until) {
			continue
		}
		done, undoErr := r.undo(ctx, a.ID, "到期自动解除", StatusExpired)
		if undoErr != nil {
			err = errors.Join(err, fmt.Errorf("解除对 %s 的封禁失败：%w", a.Address.IP, undoErr))
			continue
		}
		expired = append(expired, done)
	}
	return expired, err
}
