package fx

import "crypto/tls"

func classical() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, (comment)
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
}
