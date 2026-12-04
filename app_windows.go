package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func defaultAppConfig() string {
	return filepath.Join(os.Getenv("ProgramData"), "Translator", "client.json")
}
func reportClientError(err error, args []string) bool {
	if len(args) > 0 && args[0] != "client" {
		return false
	}
	for _, a := range args {
		if a == "-check" {
			return false
		}
	}
	msg, _ := windows.UTF16PtrFromString(cleanAppText(err.Error()))
	title, _ := windows.UTF16PtrFromString("Translator")
	windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(msg)), uintptr(unsafe.Pointer(title)), 0x10)
	return true
}
func ensureClientAdmin() (bool, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return true, nil
	}
	exe, e := os.Executable()
	if e != nil {
		return false, e
	}
	a := []string{}
	for _, s := range os.Args[1:] {
		a = append(a, syscall.EscapeArg(s))
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(strings.Join(a, " "))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return false, windows.ShellExecute(0, verb, file, args, dir, 1)
}
func hiddenPowerShell(script string) error {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"+script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if _, e := cmd.CombinedOutput(); e != nil {
		return fmt.Errorf("Windows operation failed: %v", e)
	}
	return nil
}
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func secureAppDirectory(dir string) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	name, e := windows.UTF16PtrFromString(dir)
	if e != nil {
		return e
	}
	attributes, e := windows.GetFileAttributes(name)
	if e != nil {
		return e
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("application data cannot be a linked directory")
	}
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	cmd := exec.Command("icacls.exe", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*"+user.User.Sid.String()+":(OI)(CI)F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if _, e := cmd.CombinedOutput(); e != nil {
		return fmt.Errorf("cannot secure application data")
	}
	return nil
}

var appRulePattern = regexp.MustCompile(`^Translator-App-[a-f0-9]{32}$`)

func removeAppRules(prefix string) error {
	if !appRulePattern.MatchString(prefix) {
		return fmt.Errorf("invalid firewall rule prefix")
	}
	return hiddenPowerShell("Get-NetFirewallRule -Name " + psQuote(prefix+"-*") + " -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
}
func prepareClientFirewall(cfg clientConfig) (func(), error) {
	host, port, e := net.SplitHostPort(cfg.Server)
	if e != nil {
		return nil, e
	}
	remote, e := net.ResolveIPAddr("ip4", host)
	if e != nil {
		return nil, e
	}
	ip, _, e := interfaceBinding(cfg.Interface)
	if e != nil {
		return nil, e
	}
	var b [16]byte
	if _, e = rand.Read(b[:]); e != nil {
		return nil, e
	}
	prefix := "Translator-App-" + hex.EncodeToString(b[:])
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	guard := exec.Command(exe, "guard", "-owner", strconv.Itoa(os.Getpid()), "-prefix", prefix)
	guard.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if e = guard.Start(); e != nil {
		return nil, e
	}
	go guard.Wait()
	cleanup := func() { _ = removeAppRules(prefix) }
	script := "New-NetFirewallRule -Name " + psQuote(prefix+"-UDP") + " -DisplayName 'Translator UDP' -Group 'Translator App' -Direction Outbound -Action Allow -Protocol UDP -Program " + psQuote(exe) + " -RemoteAddress " + psQuote(remote.IP.String()) + " -RemotePort " + psQuote(port) + " -InterfaceAlias " + psQuote(cfg.Interface) + " -LocalAddress " + psQuote(ip.String()) + " | Out-Null;"
	apps := append([]string{exe, filepath.Join(os.Getenv("ProgramFiles"), "INCY", "incy.exe"), filepath.Join(os.Getenv("ProgramFiles"), "INCY", "app", "resources", "bin", "incy-worker.exe")}, cfg.AllowedApps...)
	_, localPort, _ := net.SplitHostPort(cfg.Listen)
	for i, a := range apps {
		if _, e := os.Stat(a); e == nil {
			script += "New-NetFirewallRule -Name " + psQuote(fmt.Sprintf("%s-Loop-%d", prefix, i)) + " -DisplayName 'Translator local' -Group 'Translator App' -Direction Outbound -Action Allow -Protocol TCP -Program " + psQuote(a) + " -RemoteAddress 127.0.0.1 -RemotePort " + psQuote(localPort) + " | Out-Null;"
		}
	}
	if e = hiddenPowerShell(script); e != nil {
		cleanup()
		return nil, e
	}
	return cleanup, nil
}
func runAppGuard(args []string) error {
	f := flag.NewFlagSet("guard", flag.ContinueOnError)
	owner := f.Int("owner", 0, "owner PID")
	prefix := f.String("prefix", "", "rule prefix")
	if e := f.Parse(args); e != nil {
		return e
	}
	if *owner <= 0 || !appRulePattern.MatchString(*prefix) {
		return fmt.Errorf("invalid guard arguments")
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(*owner))
	if e == nil {
		windows.WaitForSingleObject(h, windows.INFINITE)
		windows.CloseHandle(h)
	}
	return removeAppRules(*prefix)
}
func openClientConsole() (func(), error) {
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	var mode uint32
	if windows.GetConsoleMode(windows.Handle(os.Stdout.Fd()), &mode) != nil {
		kernel.NewProc("AttachConsole").Call(0xffffffff)
		out, e := os.OpenFile("CONOUT$", os.O_RDWR, 0)
		if e != nil {
			kernel.NewProc("AllocConsole").Call()
			out, e = os.OpenFile("CONOUT$", os.O_RDWR, 0)
		}
		if e != nil {
			return nil, e
		}
		in, e := os.OpenFile("CONIN$", os.O_RDWR, 0)
		if e != nil {
			return nil, e
		}
		os.Stdout = out
		os.Stderr = out
		os.Stdin = in
	}
	h := windows.Handle(os.Stdout.Fd())
	if e := windows.GetConsoleMode(h, &mode); e != nil {
		return nil, e
	}
	if e := windows.SetConsoleMode(h, mode|0x0004); e != nil {
		return nil, e
	}
	title, _ := windows.UTF16PtrFromString("Translator")
	kernel.NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(title)))
	return func() { windows.SetConsoleMode(h, mode) }, nil
}
func clientConsoleKeys() (<-chan byte, func()) {
	keys := make(chan byte, 8)
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	windows.GetConsoleMode(h, &mode)
	windows.SetConsoleMode(h, mode&^(0x0002|0x0004))
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")
	callback := windows.NewCallback(func(event uint32) uintptr {
		if event == 0 || event == 1 {
			select {
			case keys <- 'q':
			default:
			}
			return 1
		}
		return 0
	})
	proc.Call(callback, 1)
	go func() {
		b := make([]byte, 1)
		for {
			if _, e := os.Stdin.Read(b); e != nil {
				return
			}
			select {
			case keys <- b[0]:
			default:
			}
		}
	}()
	return keys, func() { proc.Call(callback, 0); windows.SetConsoleMode(h, mode) }
}
func clientConsoleSize() (int, int) {
	var info windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(windows.Handle(os.Stdout.Fd()), &info) == nil {
		return max(40, int(info.Window.Right-info.Window.Left+1)), max(10, int(info.Window.Bottom-info.Window.Top+1))
	}
	return 100, 25
}
