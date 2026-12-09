//go:build windows

package textenc

import (
	"syscall"

	"golang.org/x/text/encoding"
)

var (
	encKernel32            = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleOutputCP = encKernel32.NewProc("GetConsoleOutputCP")
	procGetOEMCP           = encKernel32.NewProc("GetOEMCP")
	procGetACP             = encKernel32.NewProc("GetACP")
)

// systemFallbackEncoding inspects the active Windows console, OEM, and ANSI code pages.
// UTF-8 (65001) is skipped because callers already try strict UTF-8 first, allowing UTF-8
// terminals on CJK/legacy Windows hosts to still fall back cleanly to CP936/CP932/CP1252.
func systemFallbackEncoding() (encoding.Encoding, string, uint32) {
	cps := []uint32{
		callCodePageProc(procGetConsoleOutputCP),
		callCodePageProc(procGetOEMCP),
		callCodePageProc(procGetACP),
	}
	for _, cp := range cps {
		if cp == 0 || cp == 65001 {
			continue
		}
		if enc, name, ok := EncodingForWindowsCodePage(cp); ok {
			return enc, name, cp
		}
	}
	return nil, "", 0
}

func callCodePageProc(p *syscall.LazyProc) uint32 {
	if p == nil || p.Find() != nil {
		return 0
	}
	r1, _, _ := p.Call()
	return uint32(r1)
}
