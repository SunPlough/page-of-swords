package collect

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

const enableHint = `请安装 auditd，再以 root 身份运行以下命令，然后重新启动监控。
把 www-data 换成网站程序的运行账号：
  auditctl -a always,exit -F arch=b64 -S execve -S execveat -F uid=www-data -k ` + auditKey + `
要在重启后仍然有效，请把其中 -a 开始的内容写入 /etc/audit/rules.d/` + auditKey + `.rules`

// Ready 检查系统是否会记录程序启动。不会时返回的错误说明原因和打开的方法，由维护者自己决定是否打开。
func Ready() error {
	fd, err := openAudit()
	if errors.Is(err, unix.EPERM) {
		return errors.New("读取 audit 记录需要 root 权限，请以 root 身份运行")
	}
	if err != nil {
		return fmt.Errorf("系统不支持 audit，或者程序运行在容器里：%w", err)
	}
	unix.Close(fd)
	rules, err := oscmd.Run(context.Background(), "", "auditctl", "-l")
	if err != nil {
		return fmt.Errorf("无法查看 audit 规则：%w。%s", err, enableHint)
	}
	if !strings.Contains(rules, auditKey) {
		return errors.New("系统没有记录网站启动的程序。" + enableHint)
	}
	return nil
}

// openAudit 加入 audit 的只读广播，不影响系统中已有的 auditd。
func openAudit() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_AUDIT)
	if err != nil {
		return 0, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1 << (unix.AUDIT_NLGRP_READLOG - 1)}); err != nil {
		unix.Close(fd)
		return 0, err
	}
	return fd, nil
}

// Records 持续读取系统记录并写入 out，直到 ctx 结束。
// audit 的广播不能续读，因此不使用 cursor，监控停止期间的记录会错过。
func Records(ctx context.Context, _ string, out chan<- Record) error {
	fd, err := openAudit()
	if err != nil {
		return fmt.Errorf("读取 audit 记录失败：%w", err)
	}
	defer unix.Close(fd)
	// 定时醒来检查 ctx 是否结束。
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	var parser auditParser
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		var record Record
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ENOBUFS):
			record.Problem = "audit 记录太多，系统丢弃了一部分"
		case err != nil:
			return fmt.Errorf("读取 audit 记录失败：%w", err)
		case n < unix.NLMSG_HDRLEN:
			continue
		default:
			// 每次收到一条消息。开头是固定长度的头部，其中第 5、6 字节是类型。
			kind := uint16(buf[4]) | uint16(buf[5])<<8
			var complete bool
			if record, complete = parser.add(kind, string(buf[unix.NLMSG_HDRLEN:n])); !complete {
				continue
			}
		}
		select {
		case out <- record:
		case <-ctx.Done():
		}
	}
	return nil
}
