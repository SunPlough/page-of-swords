package store

import "os"

// makePrivateDir 创建只有当前用户能访问的目录。目录已存在时不改动。
func makePrivateDir(dir string) error { return os.MkdirAll(dir, 0o700) }
