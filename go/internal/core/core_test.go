package core

import (
	"context"
	"testing"
)

type fakeRemote struct {
	v  float64
	ok bool
}

func (f fakeRemote) RemoteSignal(context.Context, []float64) (float64, bool) { return f.v, f.ok }

func TestSignalUsesRemoteWhenAvailable(t *testing.T) {
	if got := Signal(context.Background(), fakeRemote{0.123, true}, []float64{1}); got != 0.123 {
		t.Fatalf("got %v", got)
	}
}

func TestSignalFallsBackSilently(t *testing.T) {
	xs := []float64{1, 2, 3}
	if got := Signal(context.Background(), fakeRemote{9, false}, xs); got != Preview(xs) {
		t.Fatalf("got %v want preview %v", got, Preview(xs))
	}
	if got := Signal(context.Background(), nil, xs); got != Preview(xs) {
		t.Fatal("nil remote must fall back to preview")
	}
}

func TestPreviewIsQuantised(t *testing.T) {
	v := Preview([]float64{0.3, -1.7, 2.2})
	if v*8 != float64(int(v*8)) {
		t.Fatalf("preview %v not a multiple of 1/8", v)
	}
}
