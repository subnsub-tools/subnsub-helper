//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Nothing is mounted under the helper's directories on Windows.
func uninstallCheck(uninstallPlan) string { return "" }
func mountedUnder(string) bool            { return false }
func keeperPids(string) []int             { return nil }
func uninstallExtras(uninstallPlan)       {}

// endOwnProcesses ends every other process running a program of the
// helper's: a Telegram client, a stray, a shell's host started from its
// directory. By the image path Windows reports, never by a name.
func endOwnProcesses(p uninstallPlan) {
	self := uint32(os.Getpid())
	conf := strings.ToLower(filepath.Clean(p.conf)) + `\`
	bin := strings.ToLower(filepath.Clean(p.bin))
	_, _, order := winProcTable()
	for _, pid := range order {
		if pid == 0 || pid == self {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			continue
		}
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			exe := strings.ToLower(filepath.Clean(windows.UTF16ToString(buf[:n])))
			if exe == bin || strings.HasPrefix(exe, conf) {
				windows.TerminateProcess(h, 1)
			}
		}
		windows.CloseHandle(h)
	}
}

// removeOwnFiles deletes what can go while this process still runs; its
// own program, and anything it still holds open, go after it has ended
// (supervisorsDown).
func removeOwnFiles(p uninstallPlan) {
	if err := removeAllOwn(p.conf); err != nil {
		warnf("uninstall: some of %s is still in use; it goes once subnsub has ended", p.conf)
	}
	if p.bin != "" {
		os.Remove(p.bin + ".prev")
	}
}

// supervisorsDown removes the scheduled task, then hands what is left (the
// running program, its directory if anything in it was held open, the
// program's folder if the helper was all that was in it) to a PowerShell
// that waits for this process to end. It is the last thing the helper does.
func supervisorsDown(p uninstallPlan) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, task := range installNames {
		c := exec.CommandContext(ctx, "schtasks.exe", "/Delete", "/TN", task, "/F")
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		c.Run()
	}
	if err := afterExit(p); err != nil {
		warnf("uninstall: %v; %s is left for the next start of Windows", err, p.bin)
		// The one way left: Windows deletes it at the next restart.
		if from, err := windows.UTF16PtrFromString(p.bin); err == nil {
			windows.MoveFileEx(from, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
}

// psQuote is a single-quoted PowerShell string.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func afterExit(p uninstallPlan) error {
	ps, err := exec.LookPath("powershell.exe")
	if err != nil {
		ps = filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if _, err := os.Stat(ps); err != nil {
			return errors.New("no PowerShell to finish the removal")
		}
	}
	var s strings.Builder
	s.WriteString("$ErrorActionPreference='SilentlyContinue';")
	s.WriteString("Wait-Process -Id " + strconv.Itoa(os.Getpid()) + " -Timeout 60;")
	s.WriteString("Start-Sleep -Milliseconds 500;")
	for i := 0; i < 2; i++ {
		s.WriteString("Remove-Item -LiteralPath " + psQuote(p.conf) + " -Recurse -Force;")
		if p.bin != "" {
			s.WriteString("Remove-Item -LiteralPath " + psQuote(p.bin) + " -Force;")
			s.WriteString("Remove-Item -LiteralPath " + psQuote(p.bin+".prev") + " -Force;")
			// The subnsub.cmd put beside a program installed under an
			// older name (name.go), where it is that and nobody's own.
			if shim := filepath.Join(filepath.Dir(p.bin), bridgeShim); bridgeShimOurs(shim) {
				s.WriteString("Remove-Item -LiteralPath " + psQuote(shim) + " -Force;")
			}
			// Old programs a terminal still held when an update replaced them
			// (update_windows.go).
			s.WriteString("Get-ChildItem -LiteralPath " + psQuote(filepath.Dir(p.bin)) + " -Filter " + psQuote(filepath.Base(p.bin)+".prev.*") + " -Force | Remove-Item -Force;")
		}
		s.WriteString("Start-Sleep -Seconds 2;")
	}
	if p.bin != "" {
		// The folder install.ps1 made for it, if nothing else is in it.
		dir := filepath.Dir(p.bin)
		s.WriteString("if (-not (Get-ChildItem -LiteralPath " + psQuote(dir) + " -Force | Select-Object -First 1)) { Remove-Item -LiteralPath " + psQuote(dir) + " -Force };")
	}
	c := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", s.String())
	// Out of the task's job, so ending the task does not end this too.
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_BREAKAWAY_FROM_JOB}
	if err := c.Start(); err != nil {
		c = exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-Command", s.String())
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
		if err := c.Start(); err != nil {
			return err
		}
	}
	c.Process.Release()
	return nil
}
