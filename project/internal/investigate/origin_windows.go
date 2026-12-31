package investigate

import (
	"context"
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust              = windows.NewLazySystemDLL("wintrust.dll")
	providerFromState     = wintrust.NewProc("WTHelperProvDataFromStateData")
	signerFromProvider    = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	certificateFromSigner = wintrust.NewProc("WTHelperGetProvCertFromChain")
)

// FileOrigin 验证文件的数字签名。系统自带的文件大多不带签名，而是登记在系统目录文件中，所以两处都要查。
func FileOrigin(_ context.Context, path string, f *os.File) Origin {
	signer, err := verifyEmbedded(path, f)
	if isUnsigned(err) {
		signer, err = verifyCatalog(path, f)
	}
	switch {
	case err == nil:
		return Origin{OriginTrusted, "数字签名有效，签名者是 " + signer}
	case isUnsigned(err):
		return Origin{OriginNone, "没有数字签名"}
	case errors.Is(err, windows.Errno(windows.TRUST_E_BAD_DIGEST)):
		return Origin{OriginNone, "签名之后内容被改过"}
	case errors.Is(err, windows.Errno(windows.CERT_E_REVOKED)), errors.Is(err, windows.Errno(windows.TRUST_E_EXPLICIT_DISTRUST)):
		return Origin{OriginNone, "签名证书已被吊销"}
	}
	return Origin{OriginUnknown, "签名无法验证：" + err.Error()}
}

func isUnsigned(err error) bool {
	return errors.Is(err, windows.Errno(windows.TRUST_E_NOSIGNATURE)) ||
		errors.Is(err, windows.Errno(windows.TRUST_E_SUBJECT_FORM_UNKNOWN)) ||
		errors.Is(err, windows.Errno(windows.TRUST_E_PROVIDER_UNKNOWN))
}

// verifyEmbedded 验证文件自带的签名，返回签名者。
func verifyEmbedded(path string, f *os.File) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	file := &windows.WinTrustFileInfo{FilePath: name, File: windows.Handle(f.Fd())}
	file.Size = uint32(unsafe.Sizeof(*file))
	return verify(windows.WTD_CHOICE_FILE, unsafe.Pointer(file))
}

func verify(choice uint32, subject unsafe.Pointer) (string, error) {
	data := &windows.WinTrustData{
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     choice,
		FileOrCatalogOrBlobOrSgnrOrCert: subject,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL, // 不为了验证签名而访问外网
	}
	data.Size = uint32(unsafe.Sizeof(*data))
	err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	signer := signerName(data.StateData)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return signer, err
}

// signerName 取出签名证书的名称，取不到时返回“未知”。
func signerName(state windows.Handle) string {
	const unknown = "未知"
	provider, _, _ := providerFromState.Call(uintptr(state))
	if provider == 0 {
		return unknown
	}
	signer, _, _ := signerFromProvider.Call(provider, 0, 0, 0)
	if signer == 0 {
		return unknown
	}
	r, _, _ := certificateFromSigner.Call(signer, 0)
	if r == 0 {
		return unknown
	}
	certificate := *(**struct { // CRYPT_PROVIDER_CERT 的前两项
		size    uint32
		context *windows.CertContext
	})(unsafe.Pointer(&r))
	name := make([]uint16, 256)
	windows.CertGetNameString(certificate.context, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &name[0], uint32(len(name)))
	return windows.UTF16ToString(name)
}
