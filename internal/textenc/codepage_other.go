//go:build !windows

package textenc

import "golang.org/x/text/encoding"

// systemFallbackEncoding returns no implicit non-UTF-8 fallback on non-Windows platforms.
// Callers on Unix can still opt in via MCPLEX_FALLBACK_ENCODING or per-call `{ encoding }`.
func systemFallbackEncoding() (encoding.Encoding, string, uint32) {
	return nil, "", 0
}
