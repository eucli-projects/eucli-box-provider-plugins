//go:build !windows

package openai

const secretFormatName = "file-0600-v1"

type platformProtector struct{}

func defaultProtector() SecretProtector {
	return platformProtector{}
}

func (platformProtector) Format() string {
	return secretFormatName
}

func (platformProtector) Protect(plain []byte) ([]byte, error) {
	out := make([]byte, len(plain))
	copy(out, plain)
	return out, nil
}

func (platformProtector) Unprotect(cipher []byte) ([]byte, error) {
	out := make([]byte, len(cipher))
	copy(out, cipher)
	return out, nil
}
