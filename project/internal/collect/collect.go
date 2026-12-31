// Package collect 接收操作系统主动送来的数据：系统记录和文件变化。
// 只读取，不判断是否可疑，也不修改系统。
package collect

import "time"

// Start 是一次程序启动。
type Start struct {
	Time      time.Time
	PID, PPID int
	Path      string // 程序路径
	Parent    string // 父进程的程序路径，取不到时为空
	Command   string // 完整命令行，取不到时为空
}

// Login 是一次远程登录。
type Login struct {
	Time     time.Time
	User, IP string
	OK       bool
}

// Record 是系统记录中的一条，只会填写其中一种内容。
type Record struct {
	Start *Start
	Login *Login
	// Problem 说明记录有缺失，例如无法解析，或系统来不及发送。
	Problem string
	// Cursor 是这条记录的位置，下次可以从它之后继续读。系统不支持续读时为空。
	Cursor string
}
