package main

import (
	"fmt"
	"os"
)

func defaultAppConfig() string               { return "/etc/translator/client.json" }
func reportClientError(error, []string) bool { return false }
func ensureClientAdmin() (bool, error) {
	return false, fmt.Errorf("console client is available on Windows")
}
func openClientConsole() (func(), error) { return func() {}, nil }
func secureAppDirectory(dir string) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	return os.Chmod(dir, 0700)
}
func prepareClientFirewall(clientConfig) (func(), error) { return func() {}, nil }
func runAppGuard([]string) error                         { return fmt.Errorf("guard is Windows only") }
func clientConsoleKeys() (<-chan byte, func())           { return make(chan byte), func() {} }
func clientConsoleSize() (int, int)                      { return 100, 25 }
