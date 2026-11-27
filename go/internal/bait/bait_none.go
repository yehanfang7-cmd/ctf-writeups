//go:build !(windows && cgo && (bait_refuse || bait_inject || bait_decoy))

package bait

// Variant names the planted text; "none" in the default build.
const Variant = "none"

// Touch is a no-op in the default build.
func Touch() int { return 0 }
