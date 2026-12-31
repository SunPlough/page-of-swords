package collect

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var evtQuery = wevtapi.NewProc("EvtQuery")

const (
	queryChannel = 1      // EvtQueryChannelPath
	queryWait    = 10_000 // 等待下一批记录的毫秒数
)

// Logins 读取 since 之后的远程登录记录，逐条交给 found。
func Logins(ctx context.Context, since time.Time, found func(Login)) error {
	return logins(ctx, "Security", since, found)
}

func logins(ctx context.Context, channel string, since time.Time, found func(Login)) error {
	name, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return err
	}
	query, err := windows.UTF16PtrFromString(fmt.Sprintf(
		"*[System[(EventID=%d or EventID=%d) and TimeCreated[timediff(@SystemTime) <= %d]]]",
		eventLogin, eventLoginFailed, time.Since(since).Milliseconds()))
	if err != nil {
		return err
	}
	result, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(query)), queryChannel)
	if result == 0 {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return errors.New("读取登录记录需要管理员权限")
		}
		return fmt.Errorf("读取登录记录失败：%w", err)
	}
	defer evtClose.Call(result)

	records, done := make(chan Record, 64), make(chan error, 1)
	go func() {
		done <- drain(ctx, result, queryWait, records)
		close(records)
	}()
	for r := range records {
		if r.Login != nil {
			found(*r.Login)
		}
	}
	return errors.Join(<-done, ctx.Err())
}
