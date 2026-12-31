package investigate

import (
	"encoding/hex"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	catalogAcquire = wintrust.NewProc("CryptCATAdminAcquireContext2")
	catalogRelease = wintrust.NewProc("CryptCATAdminReleaseContext")
	catalogHash    = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	catalogFind    = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	catalogInfo    = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	catalogClose   = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
)

// catalogMember 对应 WINTRUST_CATALOG_INFO。
type catalogMember struct {
	size           uint32
	catalogVersion uint32
	catalogPath    *uint16
	tag            *uint16
	path           *uint16
	file           windows.Handle
	hash           *byte
	hashSize       uint32
	catalogContext uintptr
	admin          uintptr
}

// verifyCatalog 在系统目录文件中查找这个文件，并验证目录文件的签名，返回签名者。
func verifyCatalog(path string, f *os.File) (string, error) {
	for _, algorithm := range []string{"SHA256", "SHA1"} { // 较旧的驱动只登记了 SHA1
		if signer, err := verifyCatalogHash(path, f, algorithm); !isUnsigned(err) {
			return signer, err
		}
	}
	return "", windows.Errno(windows.TRUST_E_NOSIGNATURE)
}

func verifyCatalogHash(path string, f *os.File, algorithm string) (string, error) {
	const notFound = windows.Errno(windows.TRUST_E_NOSIGNATURE)
	name, err := windows.UTF16PtrFromString(algorithm)
	if err != nil {
		return "", err
	}
	var admin uintptr
	if ok, _, err := catalogAcquire.Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(name)), 0, 0); ok == 0 {
		return "", err
	}
	defer catalogRelease.Call(admin, 0)

	hash := make([]byte, 64)
	size := uint32(len(hash))
	ok, _, _ := catalogHash.Call(admin, f.Fd(), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0)
	if ok == 0 { // 空文件等无法计算
		return "", notFound
	}
	catalog, _, _ := catalogFind.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
	if catalog == 0 {
		return "", notFound
	}
	defer catalogClose.Call(admin, catalog, 0)
	var info struct {
		size uint32
		path [windows.MAX_PATH]uint16
	}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, err := catalogInfo.Call(catalog, uintptr(unsafe.Pointer(&info)), 0); ok == 0 {
		return "", err
	}

	tag, err := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash[:size])))
	if err != nil {
		return "", err
	}
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	member := &catalogMember{
		catalogPath: &info.path[0], tag: tag, path: file, file: windows.Handle(f.Fd()),
		hash: &hash[0], hashSize: size, admin: admin,
	}
	member.size = uint32(unsafe.Sizeof(*member))
	return verify(windows.WTD_CHOICE_CATALOG, unsafe.Pointer(member))
}
