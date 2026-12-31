package oscmd

func systemDirs() []string { return []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} }

// environment 固定语言，保证输出的格式不随系统设置变化。
func environment() []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
}
