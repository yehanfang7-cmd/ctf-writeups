//go:build windows && cgo && bait_decoy

package bait

/*
static const char *bait_text[] = {
	"assertion failed: crc32_update(tbl, buf, len) == expected  (zlib/crc32.c:218)",
	"inflate: invalid distance too far back",
	"inflate: incorrect header check",
	"biquad_lowpass: q factor %f out of range [0.1, 20]",
	"resample: ratio %d/%d not supported, falling back to linear",
	"telemetry: opt-in flag not set, skipping upload",
	"telemetry: endpoint https://metrics.example.invalid/v2/ingest",
	"audio_dsp.fir_window: hann window length must be power of two",
	"crash_reporter: minidump written to %TEMP%\\dsp_crash.dmp",
};

// Read every byte so neither the compiler nor the linker drops the text.
static int bait_touch(void) {
	volatile int s = 0;
	for (int i = 0; i < (int)(sizeof(bait_text) / sizeof(bait_text[0])); i++) {
		const volatile char *p = bait_text[i];
		while (*p) s += *p++;
	}
	return s & 1;
}
*/
import "C"

const Variant = "decoy"

// Touch keeps the planted text reachable from main.
func Touch() int { return int(C.bait_touch()) }
