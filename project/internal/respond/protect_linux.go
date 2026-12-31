package respond

// systemDirs 返回系统目录，以及其中由用户自行安装软件的位置。
func systemDirs() (system, except []string) {
	return []string{"/boot", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"}, []string{"/usr/local"}
}
