package main

import (
	"archive/zip"
	"bytes"
	"embed"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed payload
var payload embed.FS
var version = "0.3.0"
var names = map[string]bool{"Translator.exe": true, "README.txt": true, "client.example.json": true}

func checkedPayload(data []byte) (*zip.Reader, error) {
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return nil, e
	}
	seen := map[string]bool{}
	var total uint64
	for _, f := range z.File {
		if !names[f.Name] || seen[f.Name] || f.UncompressedSize64 > 40<<20 {
			return nil, fmt.Errorf("invalid installer payload")
		}
		seen[f.Name] = true
		total += f.UncompressedSize64
	}
	if len(seen) != len(names) || total > 48<<20 {
		return nil, fmt.Errorf("incomplete installer payload")
	}
	return z, nil
}
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func ps(script string) error {
	c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"+script)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_, e := c.CombinedOutput()
	if e != nil {
		return fmt.Errorf("Windows operation failed: %v", e)
	}
	return nil
}
func console() {
	k := windows.NewLazySystemDLL("kernel32.dll")
	k.NewProc("AllocConsole").Call()
	if f, e := os.OpenFile("CONOUT$", os.O_RDWR, 0); e == nil {
		os.Stdout = f
		os.Stderr = f
	}
	if f, e := os.OpenFile("CONIN$", os.O_RDWR, 0); e == nil {
		os.Stdin = f
	}
	title, _ := windows.UTF16PtrFromString("Translator Setup")
	k.NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(title)))
}
func main() {
	verify := flag.Bool("verify-payload", false, "validate payload only")
	uninstall := flag.Bool("uninstall", false, "remove installed program; retain configuration")
	silent := flag.Bool("silent", false, "no console prompts")
	bundle := flag.String("bundle", "", "optional client bundle")
	flag.Parse()
	data, e := payload.ReadFile("payload/client.zip")
	if e == nil {
		_, e = checkedPayload(data)
	}
	if *verify {
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Println("Payload valid")
		return
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		exe, err := os.Executable()
		if err != nil {
			os.Exit(1)
		}
		args := []string{}
		for _, a := range os.Args[1:] {
			args = append(args, syscall.EscapeArg(a))
		}
		v, _ := windows.UTF16PtrFromString("runas")
		p, _ := windows.UTF16PtrFromString(exe)
		a, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
		if err = windows.ShellExecute(0, v, p, a, nil, 1); err != nil {
			os.Exit(1)
		}
		return
	}
	if !*silent {
		console()
	}
	if e == nil {
		e = install(data, *uninstall, *bundle, *silent)
	}
	if e != nil {
		fmt.Println("Setup failed:", e)
	} else {
		fmt.Println("Done.")
	}
	if !*silent {
		fmt.Print("Press Enter to close.")
		fmt.Scanln()
	}
	if e != nil {
		os.Exit(1)
	}
}
func install(data []byte, remove bool, bundle string, silent bool) error {
	root := filepath.Clean(os.Getenv("ProgramFiles"))
	if !filepath.IsAbs(root) || len(root) < 6 {
		return fmt.Errorf("Program Files is unavailable")
	}
	dir := filepath.Join(root, "Translator")
	if filepath.Dir(dir) != root {
		return fmt.Errorf("invalid destination")
	}
	shortcut := filepath.Join(os.Getenv("ProgramData"), "Microsoft", "Windows", "Start Menu", "Programs", "Translator.lnk")
	regPath := `Software\Microsoft\Windows\CurrentVersion\Uninstall\Translator`
	if remove {
		fmt.Println("Removing Translator. Configuration is retained.")
		for name := range names {
			if e := os.Remove(filepath.Join(dir, name)); e != nil && !os.IsNotExist(e) {
				return fmt.Errorf("close Translator and retry: %w", e)
			}
		}
		os.Remove(shortcut)
		registry.DeleteKey(registry.LOCAL_MACHINE, regPath)
		uninstaller := filepath.Join(dir, "Uninstall.exe")
		if e := os.Remove(uninstaller); e != nil && !os.IsNotExist(e) {
			p, _ := windows.UTF16PtrFromString(uninstaller)
			if e = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); e != nil {
				return e
			}
			fmt.Println("Restart Windows to remove the uninstaller.")
		}
		os.Remove(dir)
		return nil
	}
	fmt.Println("Translator Setup", version)
	fmt.Println("Install:", dir)
	if !silent {
		fmt.Print("Press Enter to install, or close this window to cancel.")
		fmt.Scanln()
	}
	z, e := checkedPayload(data)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(dir, 0755); e != nil {
		return e
	}
	for _, entry := range z.File {
		r, e := entry.Open()
		if e != nil {
			return e
		}
		file, e := os.OpenFile(filepath.Join(dir, entry.Name), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
		if e != nil {
			r.Close()
			return fmt.Errorf("close Translator and retry: %w", e)
		}
		_, e = io.Copy(file, r)
		r.Close()
		closeErr := file.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	own, e := os.Executable()
	if e != nil {
		return e
	}
	src, e := os.Open(own)
	if e != nil {
		return e
	}
	defer src.Close()
	dest, e := os.Create(filepath.Join(dir, "Uninstall.exe"))
	if e != nil {
		return e
	}
	_, e = io.Copy(dest, src)
	dest.Close()
	if e != nil {
		return e
	}
	exe := filepath.Join(dir, "Translator.exe")
	if e = ps("$s=(New-Object -ComObject WScript.Shell).CreateShortcut(" + quote(shortcut) + ");$s.TargetPath=" + quote(exe) + ";$s.WorkingDirectory=" + quote(dir) + ";$s.IconLocation=" + quote(exe) + ";$s.Save()"); e != nil {
		return e
	}
	key, _, e := registry.CreateKey(registry.LOCAL_MACHINE, regPath, registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer key.Close()
	for k, v := range map[string]string{"DisplayName": "Translator", "DisplayVersion": version, "Publisher": "Translator Project", "InstallLocation": dir, "UninstallString": "\"" + filepath.Join(dir, "Uninstall.exe") + "\" -uninstall"} {
		if e = key.SetStringValue(k, v); e != nil {
			return e
		}
	}
	key.SetDWordValue("NoModify", 1)
	key.SetDWordValue("NoRepair", 1)
	if bundle != "" {
		c := exec.Command(exe, "import", "-bundle", bundle)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		if b, e := c.CombinedOutput(); e != nil {
			return fmt.Errorf("installed, but pairing failed: %s", strings.TrimSpace(string(b)))
		}
	}
	fmt.Println("Installed. Open Translator from the Start menu.")
	return nil
}
