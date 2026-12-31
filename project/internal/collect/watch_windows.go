package collect

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const watchedChanges = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_DIR_NAME |
	windows.FILE_NOTIFY_CHANGE_SIZE | windows.FILE_NOTIFY_CHANGE_LAST_WRITE

// Watch 监听目录及其所有子目录，把有变化的路径写入 out，直到 ctx 结束。
// 变化太多、系统来不及逐个通知时，写入 root 本身，表示需要重新检查整个目录。
// Windows 用一个句柄就能监听整棵目录树，因此不需要 skip。
func Watch(ctx context.Context, root string, _ func(dir string) bool, out chan<- string) error {
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}
	dir, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return fmt.Errorf("监听 %s 失败：%w", root, err)
	}
	defer windows.CloseHandle(dir)
	done, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(done)

	buf := make([]uint32, 16<<10) // 64 KB，是网络共享目录允许的上限
	for {
		n, err := readChanges(ctx, dir, done, buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil && !errors.Is(err, windows.ERROR_NOTIFY_ENUM_DIR) {
			return fmt.Errorf("监听 %s 失败：%w", root, err)
		}
		paths := []string{root}
		if n > 0 {
			paths = changedPaths(root, unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), n))
		}
		for _, p := range paths {
			select {
			case out <- p:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

// readChanges 等待下一批变化，返回写入 buf 的字节数。
func readChanges(ctx context.Context, dir, done windows.Handle, buf []uint32) (uint32, error) {
	overlapped := windows.Overlapped{HEvent: done}
	if err := windows.ReadDirectoryChanges(dir, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*4), true, watchedChanges, nil, &overlapped, 0); err != nil {
		return 0, err
	}
	// 取消后仍要等系统确认，否则它可能继续写入已经释放的内存。
	defer context.AfterFunc(ctx, func() { windows.CancelIoEx(dir, &overlapped) })()
	var n uint32
	err := windows.GetOverlappedResult(dir, &overlapped, &n, true)
	return n, err
}

func changedPaths(root string, buf []byte) []string {
	var paths []string
	for {
		info := (*windows.FileNotifyInformation)(unsafe.Pointer(&buf[0]))
		name := unsafe.Slice(&info.FileName, info.FileNameLength/2)
		if info.Action != windows.FILE_ACTION_RENAMED_OLD_NAME {
			paths = append(paths, filepath.Join(root, windows.UTF16ToString(name)))
		}
		if info.NextEntryOffset == 0 {
			return paths
		}
		buf = buf[info.NextEntryOffset:]
	}
}
