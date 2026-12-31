package collect

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	advapi32         = windows.NewLazySystemDLL("advapi32.dll")
	auditQueryPolicy = advapi32.NewProc("AuditQuerySystemPolicy")
	auditFree        = advapi32.NewProc("AuditFree")
)

// processCreation 是“审核进程创建”的编号。名称会随系统语言变化，编号不会。
var processCreation = windows.GUID{Data1: 0x0CCE922B, Data2: 0x69AE, Data3: 0x11D9, Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}

const enableHint = `请以管理员身份在命令提示符中运行以下两条命令，然后重新启动监控：
  auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable
  reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`

// Ready 检查系统是否会记录程序启动。不会时返回的错误说明原因和打开的方法，由维护者自己决定是否打开。
func Ready() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("读取安全日志需要管理员权限，请以管理员身份运行")
	}
	enabled, err := auditEnabled()
	if err != nil {
		return fmt.Errorf("无法确认系统是否记录程序启动：%w", err)
	}
	if !enabled {
		return errors.New("系统没有记录程序启动。" + enableHint)
	}
	if !commandLineIncluded() {
		return errors.New("系统记录了程序启动，但没有记录命令行。" + enableHint)
	}
	return nil
}

func auditEnabled() (bool, error) {
	// AUDIT_POLICY_INFORMATION：子类编号、审核设置、所属大类编号。
	var info *struct {
		Subcategory windows.GUID
		Setting     uint32
		Category    windows.GUID
	}
	ok, _, err := auditQueryPolicy.Call(uintptr(unsafe.Pointer(&processCreation)), 1, uintptr(unsafe.Pointer(&info)))
	if ok&0xff == 0 { // 返回值是单字节的 BOOLEAN，其余位没有意义
		return false, err
	}
	defer auditFree.Call(uintptr(unsafe.Pointer(info)))
	const success = 1
	return info.Setting&success != 0, nil
}

func commandLineIncluded() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue("ProcessCreationIncludeCmdLine_Enabled")
	return err == nil && value == 1
}
