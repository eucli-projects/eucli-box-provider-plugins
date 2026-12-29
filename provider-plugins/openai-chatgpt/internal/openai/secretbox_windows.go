//go:build windows

package openai

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	secretFormatName       = "dpapi-v1"
	cryptProtectUIForbid   = 0x1
	cryptProtectLocalError = "DPAPI"
)

var (
	modCrypt32         = syscall.NewLazyDLL("crypt32.dll")
	modKernel32        = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtect   = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotect = modCrypt32.NewProc("CryptUnprotectData")
	procLocalFree      = modKernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func bytesToBlob(data []byte) *dataBlob {
	if len(data) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(data)),
		pbData: &data[0],
	}
}

func blobToBytes(blob dataBlob) []byte {
	if blob.cbData == 0 || blob.pbData == nil {
		return nil
	}
	src := unsafe.Slice(blob.pbData, blob.cbData)
	out := make([]byte, len(src))
	copy(out, src)
	return out
}

type platformProtector struct{}

func defaultProtector() SecretProtector {
	return platformProtector{}
}

func (platformProtector) Format() string {
	return secretFormatName
}

func (platformProtector) Protect(plain []byte) ([]byte, error) {
	inBlob := bytesToBlob(plain)
	var outBlob dataBlob
	r1, _, callErr := procCryptProtect.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbid),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("%s 加密失败: %w", cryptProtectLocalError, callErr)
	}
	defer func() {
		if outBlob.pbData != nil {
			_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
		}
	}()
	return blobToBytes(outBlob), nil
}

func (platformProtector) Unprotect(cipher []byte) ([]byte, error) {
	inBlob := bytesToBlob(cipher)
	var outBlob dataBlob
	r1, _, callErr := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbid),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("%s 解密失败: %w", cryptProtectLocalError, callErr)
	}
	defer func() {
		if outBlob.pbData != nil {
			_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
		}
	}()
	return blobToBytes(outBlob), nil
}
