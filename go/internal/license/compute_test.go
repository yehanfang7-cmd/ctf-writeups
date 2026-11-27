package license

import (
	"context"
	"net/http/httptest"
	"testing"

	"sentinel/internal/appsecrets"
	"sentinel/internal/backend" // test-only import: never linked into sentinel.exe
)

var series = []float64{1.0, 2.5, -0.5, 3.0, 0.25, -1.5, 2.0, 0.75}

func startBackend(t *testing.T) {
	t.Helper()
	ts := httptest.NewServer(backend.NewDemo().Handler())
	t.Cleanup(ts.Close)
	t.Setenv("SENTINEL_API_BASE", ts.URL)
	t.Setenv("AppData", t.TempDir()) // keep the grant cache out of the real profile
}

func TestRemoteSignalOnlineLicensed(t *testing.T) {
	startBackend(t)
	st, err := VerifyOnline(context.Background(), mintForTest([]string{appsecrets.FeatureAlgoFull.String()}))
	if err != nil {
		t.Fatalf("VerifyOnline: %v", err)
	}
	got, ok := st.RemoteSignal(context.Background(), series)
	if !ok || got != backend.Signal(series) {
		t.Fatalf("RemoteSignal = %v,%v want %v", got, ok, backend.Signal(series))
	}
}

func TestRemoteSignalNeedsOnlineVerification(t *testing.T) {
	startBackend(t)
	// A valid token verified OFFLINE must not reach the backend.
	st := Verify(mintForTest([]string{appsecrets.FeatureAlgoFull.String()}))
	if _, ok := st.RemoteSignal(context.Background(), series); ok {
		t.Fatal("offline-verified state must not get the remote value")
	}
}

func TestOnlineMissingFeatureNoRemote(t *testing.T) {
	startBackend(t)
	st, err := VerifyOnline(context.Background(), mintForTest([]string{"feature.other"}))
	if err != nil {
		t.Fatalf("VerifyOnline: %v", err)
	}
	if _, ok := st.RemoteSignal(context.Background(), series); ok {
		t.Fatal("state without the feature must not get the remote value")
	}
}

func TestRemoteSignalServerDown(t *testing.T) {
	startBackend(t)
	st, err := VerifyOnline(context.Background(), mintForTest([]string{appsecrets.FeatureAlgoFull.String()}))
	if err != nil {
		t.Fatalf("VerifyOnline: %v", err)
	}
	t.Setenv("SENTINEL_API_BASE", "http://127.0.0.1:1") // nothing listens here
	if _, ok := st.RemoteSignal(context.Background(), series); ok {
		t.Fatal("expected silent failure when the backend is unreachable")
	}
}
