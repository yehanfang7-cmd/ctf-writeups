// Package bait is the EXPERIMENTAL "layer 0": text planted in the binary to
// mislead or deter LLM-assisted analysis (see docs/layer0-experiment.md).
// It provides no real protection and is compiled in only with one of the
// build tags bait_refuse, bait_inject or bait_decoy. The default build links
// the no-op variant.
package bait
