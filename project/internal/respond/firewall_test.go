package respond

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

// fakeFirewall 只记录应当生效的规则。
type fakeFirewall struct {
	active []rule
	err    error
}

func (f *fakeFirewall) add(_ context.Context, _ rule, active []rule) error {
	return f.set(active)
}

func (f *fakeFirewall) remove(_ context.Context, _ rule, active []rule) error {
	return f.set(active)
}

func (f *fakeFirewall) restore(_ context.Context, active []rule) error { return f.set(active) }

func (f *fakeFirewall) set(active []rule) error {
	if f.err == nil {
		f.active = active
	}
	return f.err
}

func TestBlockExpires(t *testing.T) {
	r, _ := setup(t)
	wall := r.firewall.(*fakeFirewall)
	a, err := propose(t, r, BlockIP, "::ffff:203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if len(wall.active) != 0 {
		t.Fatal("只提交申请时不应修改防火墙")
	}
	if a, err = r.Approve(t.Context(), a.ID, "tester"); err != nil {
		t.Fatal(err)
	}
	if len(wall.active) != 1 || wall.active[0].ip != netip.MustParseAddr("203.0.113.9") || !wall.active[0].until.Equal(a.Address.Until) {
		t.Errorf("规则有误：%+v", wall.active)
	}
	if _, err := propose(t, r, BlockIP, "203.0.113.9"); err == nil {
		t.Error("已经封禁的 IP 不应重复申请")
	}

	wall.active = nil // 模拟重启后规则丢失
	if err := r.RestoreFirewall(t.Context()); err != nil || len(wall.active) != 1 {
		t.Errorf("没有恢复规则：%v，%v", wall.active, err)
	}

	if list, err := r.Expire(t.Context(), time.Now()); err != nil || len(list) != 0 {
		t.Errorf("还没有到期：%v，%v", list, err)
	}
	wall.err = errors.New("失败")
	if _, err := r.Expire(t.Context(), a.Address.Until); err == nil {
		t.Error("解除失败时应报错，留待下次重试")
	}
	wall.err = nil
	list, err := r.Expire(t.Context(), a.Address.Until)
	if err != nil || len(list) != 1 || list[0].Status != StatusExpired || len(wall.active) != 0 {
		t.Errorf("到期后应解除：%+v，%v", list, err)
	}
	if _, err := propose(t, r, BlockIP, "203.0.113.9"); err != nil {
		t.Errorf("到期后应允许再次封禁：%v", err)
	}
}

func TestFailedBlockIsRecorded(t *testing.T) {
	r, _ := setup(t)
	r.firewall = &fakeFirewall{err: errors.New("没有权限")}
	a, err := propose(t, r, BlockIP, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if a, err = r.Approve(t.Context(), a.ID, "tester"); err == nil || a.Status != StatusFailed {
		t.Errorf("%+v，%v", a, err)
	}
}

func TestBlockRefusesUnsafeTargets(t *testing.T) {
	r, _ := setup(t)
	for _, ip := range []string{
		"", "abc", "127.0.0.1", "::1", "10.1.2.3", "192.168.1.1", "100.64.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1", "fe80::1", "fd00::1",
		"8.8.4.4", "::ffff:8.8.4.4", "203.0.113.0/24", "1.2.3.4; reboot",
	} {
		if _, err := propose(t, r, BlockIP, ip); err == nil {
			t.Errorf("%q 应当被拒绝", ip)
		}
	}
}

func TestClosePortRefusesUnsafeTargets(t *testing.T) {
	r, _ := setup(t)
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	loopback := strconv.Itoa(local.Addr().(*net.TCPAddr).Port)
	for _, port := range []string{"", "0", "65536", "-1", "80", "443", "22", "3389", loopback, "6379 && reboot"} {
		if _, err := propose(t, r, ClosePort, port); err == nil {
			t.Errorf("%q 应当被拒绝", port)
		}
	}
}
