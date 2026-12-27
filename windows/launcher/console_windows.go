//go:build windows

package main

import "syscall"

// setupConsole switches the console to UTF-8 so accented French text displays correctly.
func setupConsole() {
	k := syscall.NewLazyDLL("kernel32.dll")
	_, _, _ = k.NewProc("SetConsoleOutputCP").Call(65001)
	_, _, _ = k.NewProc("SetConsoleCP").Call(65001)
}
