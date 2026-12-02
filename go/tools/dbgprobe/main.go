//go:build windows && cgo

// Command dbgprobe is a RESEARCH tool (docs/research-12h.md, stage 9): it
// runs the same Win32 / NT queries as internal/guard's layer-4 probes but
// prints each result separately, so a run under a debugger (and under an
// anti-anti-debug tool such as ScyllaHide) shows exactly which probe still
// fires. Output is one "name=value" per line; "hit" marks a probe that would
// report a debugger.
package main

/*
#include <windows.h>
typedef LONG (NTAPI *pNtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static int p_isdbg(void) { return IsDebuggerPresent() ? 1 : 0; }
static int p_remote(void) {
    BOOL r = FALSE;
    return (CheckRemoteDebuggerPresent(GetCurrentProcess(), &r) && r) ? 1 : 0;
}
static long long p_ntq(ULONG cls, LONG *st) {
    pNtQIP f = (pNtQIP)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    unsigned long long v = 0;
    ULONG sz = (cls == 0x1f) ? 4 : 8;
    *st = f(GetCurrentProcess(), cls, &v, sz, NULL);
    return (long long)v;
}
static double p_timing(void) {
    LARGE_INTEGER freq, a, b;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&a);
    volatile unsigned long long acc = 0;
    for (int i = 0; i < 200000; i++) { acc += (unsigned long long)i * 2654435761ULL; }
    QueryPerformanceCounter(&b);
    return (double)(b.QuadPart - a.QuadPart) * 1000.0 / (double)freq.QuadPart;
}
*/
import "C"

import "fmt"

func hit(b bool) string {
	if b {
		return " hit"
	}
	return ""
}

func main() {
	d := C.p_isdbg() != 0
	fmt.Printf("IsDebuggerPresent=%v%s\n", d, hit(d))
	r := C.p_remote() != 0
	fmt.Printf("CheckRemoteDebuggerPresent=%v%s\n", r, hit(r))
	var st C.LONG
	port := C.p_ntq(7, &st)
	fmt.Printf("ProcessDebugPort=0x%x status=0x%x%s\n", int64(port), uint32(st), hit(st == 0 && port != 0))
	flags := C.p_ntq(0x1f, &st)
	fmt.Printf("ProcessDebugFlags=%d status=0x%x%s\n", int64(flags), uint32(st), hit(st == 0 && flags == 0))
	obj := C.p_ntq(0x1e, &st)
	fmt.Printf("ProcessDebugObjectHandle=0x%x status=0x%x%s\n", int64(obj), uint32(st), hit(st == 0 && obj != 0))
	ms := float64(C.p_timing())
	fmt.Printf("timing_ms=%.3f%s\n", ms, hit(ms > 200))
}
