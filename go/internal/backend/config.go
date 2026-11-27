package backend

import "sentinel/internal/appsecrets"

// NewDemo builds a Server from the demo secrets in internal/appsecrets.
// Production loads its private key from a secret store instead.
func NewDemo() *Server {
	var key []byte
	_ = appsecrets.LicenseSalt.Reveal(func(b []byte) { key = append([]byte(nil), b...) })
	return &Server{
		Key:         key,
		FeatureFull: appsecrets.FeatureAlgoFull.String(),
		LicensePath: appsecrets.LicenseVerifyPath.String(),
		ComputePath: appsecrets.SignalComputePath.String(),
	}
}
