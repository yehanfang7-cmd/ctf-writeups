//go:build windows

// Command minidbg runs a program under a real (minimal) Win32 debugger so
// scripts/verify.ps1 can check the layer-4 claim "a debugged run silently
// degrades": the child is created with DEBUG_ONLY_THIS_PROCESS, so
// IsDebuggerPresent, ProcessDebugPort/Flags/ObjectHandle all report a
// debugger, exactly as under x64dbg/WinDbg. minidbg only pumps debug events
// (no breakpoints, no single-stepping) and relays the child's stdout.
//
//	minidbg [-hide-peb] <exe> [args...]
//
// -hide-peb mimics the most basic anti-anti-debug tools: when the debuggee is
// created, minidbg clears PEB.BeingDebugged (so IsDebuggerPresent returns
// false) but leaves the kernel-side debug port/object visible.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	debugOnlyThisProcess = 0x00000002
	exceptionDebugEvent  = 1
	createProcessEvent   = 3
	exitProcessEvent     = 5
	loadDllEvent         = 6
	dbgContinue          = 0x00010002
	dbgExceptionNotHandl = 0x80010001
	statusBreakpoint     = 0x80000003
	statusWx86Breakpoint = 0x4000001F
	infinite             = 0xFFFFFFFF
)

var (
	k32                = syscall.NewLazyDLL("kernel32.dll")
	waitForDebugEvent  = k32.NewProc("WaitForDebugEvent")
	continueDebugEvent = k32.NewProc("ContinueDebugEvent")
	writeProcessMemory = k32.NewProc("WriteProcessMemory")
	ntQueryInfoProcess = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess")
)

// clearBeingDebugged zeroes PEB.BeingDebugged (offset 2) in the debuggee.
func clearBeingDebugged(h syscall.Handle) error {
	var pbi [6]uintptr // PROCESS_BASIC_INFORMATION; PebBaseAddress is [1]
	if st, _, _ := ntQueryInfoProcess.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&pbi)), unsafe.Sizeof(pbi), 0); st != 0 {
		return fmt.Errorf("NtQueryInformationProcess: 0x%x", st)
	}
	var zero byte
	if r, _, err := writeProcessMemory.Call(uintptr(h), pbi[1]+2, uintptr(unsafe.Pointer(&zero)), 1, 0); r == 0 {
		return err
	}
	return nil
}

// debugEvent mirrors DEBUG_EVENT on amd64 (176 bytes; union at offset 16).
type debugEvent struct {
	Code uint32
	PID  uint32
	TID  uint32
	_    uint32
	U    [160]byte
}

func main() {
	args := os.Args[1:]
	hidePEB := len(args) > 0 && args[0] == "-hide-peb"
	if hidePEB {
		args = args[1:]
	}
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: minidbg [-hide-peb] <exe> [args...]")
		os.Exit(2)
	}
	// Debug events are delivered to the thread that created the debuggee.
	runtime.LockOSThread()

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: debugOnlyThisProcess}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "minidbg:", err)
		os.Exit(1)
	}

	exitCode := uint32(0)
	for {
		var ev debugEvent
		if r, _, err := waitForDebugEvent.Call(uintptr(unsafe.Pointer(&ev)), infinite); r == 0 {
			fmt.Fprintln(os.Stderr, "minidbg: WaitForDebugEvent:", err)
			os.Exit(1)
		}
		status := uintptr(dbgContinue)
		switch ev.Code {
		case exceptionDebugEvent:
			code := *(*uint32)(unsafe.Pointer(&ev.U[0]))
			if code != statusBreakpoint && code != statusWx86Breakpoint {
				status = dbgExceptionNotHandl // let the debuggee's own handlers run
			}
		case createProcessEvent, loadDllEvent:
			// hFile is the first field of both structs; close it.
			if h := *(*syscall.Handle)(unsafe.Pointer(&ev.U[0])); h != 0 {
				syscall.CloseHandle(h)
			}
			if ev.Code == createProcessEvent && hidePEB {
				// CREATE_PROCESS_DEBUG_INFO.hProcess follows hFile.
				hp := *(*syscall.Handle)(unsafe.Pointer(&ev.U[8]))
				if err := clearBeingDebugged(hp); err != nil {
					fmt.Fprintln(os.Stderr, "minidbg: hide-peb:", err)
				}
			}
		case exitProcessEvent:
			exitCode = *(*uint32)(unsafe.Pointer(&ev.U[0]))
		}
		continueDebugEvent.Call(uintptr(ev.PID), uintptr(ev.TID), status)
		if ev.Code == exitProcessEvent {
			break
		}
	}
	_ = cmd.Wait()
	os.Exit(int(exitCode))
}
