package collect

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi      = windows.NewLazySystemDLL("wevtapi.dll")
	evtSubscribe = wevtapi.NewProc("EvtSubscribe")
	evtBookmark  = wevtapi.NewProc("EvtCreateBookmark")
	evtNext      = wevtapi.NewProc("EvtNext")
	evtRender    = wevtapi.NewProc("EvtRender")
	evtClose     = wevtapi.NewProc("EvtClose")
)

const (
	fromNow       = 1 // EvtSubscribeToFutureEvents
	afterBookmark = 3 // EvtSubscribeStartAfterBookmark
	renderXML     = 1 // EvtRenderEventXml
)

// source 是要读取的日志。测试时会换成普通用户也能读取的日志。
type source struct{ channel, query string }

var security = source{"Security", fmt.Sprintf("*[System[(EventID=%d or EventID=%d or EventID=%d)]]", eventStart, eventLogin, eventLoginFailed)}

// Records 持续读取系统记录并写入 out，直到 ctx 结束。
// cursor 是上次读到的位置，留空表示只读取新产生的记录。
func Records(ctx context.Context, cursor string, out chan<- Record) error {
	return security.read(ctx, cursor, out)
}

func (s source) read(ctx context.Context, cursor string, out chan<- Record) error {
	// 初始为已触发：先读一次之后，系统才会在有新记录时发出通知。
	ready, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ready)
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(stop)
	defer context.AfterFunc(ctx, func() { windows.SetEvent(stop) })()

	sub, err := s.subscribe(ready, cursor)
	if err != nil {
		return fmt.Errorf("读取系统日志失败：%w", err)
	}
	defer evtClose.Call(sub)
	for {
		if _, err := windows.WaitForMultipleObjects([]windows.Handle{stop, ready}, false, windows.INFINITE); err != nil {
			return err
		}
		windows.ResetEvent(ready) // 先重置再读取，读取期间到达的新记录才不会漏掉通知
		if err := drain(ctx, sub, 0, out); err != nil || ctx.Err() != nil {
			return err
		}
	}
}

func (s source) subscribe(ready windows.Handle, cursor string) (uintptr, error) {
	channel, err := windows.UTF16PtrFromString(s.channel)
	if err != nil {
		return 0, err
	}
	query, err := windows.UTF16PtrFromString(s.query)
	if err != nil {
		return 0, err
	}
	var bookmark uintptr
	flags := uintptr(fromNow)
	if id, err := strconv.ParseUint(cursor, 10, 64); err == nil {
		text, err := windows.UTF16PtrFromString(fmt.Sprintf(
			`<BookmarkList><Bookmark Channel='%s' RecordId='%d' IsCurrent='true'/></BookmarkList>`, s.channel, id))
		if err != nil {
			return 0, err
		}
		if bookmark, _, err = evtBookmark.Call(uintptr(unsafe.Pointer(text))); bookmark == 0 {
			return 0, err
		}
		defer evtClose.Call(bookmark)
		flags = afterBookmark
	}
	sub, _, err := evtSubscribe.Call(0, uintptr(ready), uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(query)), bookmark, 0, 0, flags)
	if sub == 0 {
		return 0, err
	}
	return sub, nil
}

// drain 读完当前所有的记录。wait 是等待下一批记录的毫秒数。
func drain(ctx context.Context, sub, wait uintptr, out chan<- Record) error {
	var events [64]uintptr
	for {
		var n uint32
		ok, _, err := evtNext.Call(sub, uintptr(len(events)), uintptr(unsafe.Pointer(&events[0])), wait, 0, uintptr(unsafe.Pointer(&n)))
		if ok == 0 {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) || errors.Is(err, windows.ERROR_TIMEOUT) {
				return nil
			}
			// 订阅中没有新记录时，系统有时返回这个错误。查询不会，因此只在不等待时忽略。
			if errors.Is(err, windows.ERROR_INVALID_OPERATION) && n == 0 && wait == 0 {
				return nil
			}
			return fmt.Errorf("读取系统日志失败：%w", err)
		}
		for _, e := range events[:n] {
			text, err := render(e)
			evtClose.Call(e)
			record := parseEvent(text)
			if err != nil {
				record = Record{Problem: fmt.Sprintf("有一条系统日志无法读取：%v", err)}
			}
			select {
			case out <- record:
			case <-ctx.Done():
			}
		}
	}
}

func render(event uintptr) (string, error) {
	buf := make([]uint16, 8<<10)
	for {
		var used, count uint32
		ok, _, err := evtRender.Call(0, event, renderXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
		if ok != 0 {
			return windows.UTF16ToString(buf), nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", err
		}
		buf = make([]uint16, used/2+1)
	}
}
