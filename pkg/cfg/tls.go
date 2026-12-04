/*

Copyright 2020 The Vouch Proxy Authors.
Use of this source code is governed by The MIT License (MIT) that
can be found in the LICENSE file. Software distributed under The
MIT License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES
OR CONDITIONS OF ANY KIND, either express or implied.

*/

package cfg

import (
	"crypto/tls"
)

// TLSConfig config returns a *tls.Config with the specified profile (modern, intermediate, old, default) configuration.
func TLSConfig(profile string) *tls.Config {
	c := &tls.Config{}

	// Source: https://configurator.tlsref.org/#server=go&version=1.23.3&config=intermediate&hsts&guideline=6.0
	switch profile {
	case "modern":
		c = &tls.Config{
			MinVersion: tls.VersionTLS13,
		}
	case "intermediate":
		c = &tls.Config{
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: nil, // explicitly use go's default curve preferences for intermediate profile
			CipherSuites:     nil, // explicity use go's default cipher suites for intermediate profile
		}
		log.Info("TLSConfig: using 'intermediate' profile, consider using 'modern' profile for better security")
	case "old":
		c = &tls.Config{
			MinVersion:   tls.VersionTLS10,
			CipherSuites: nil, // explicity use go's default cipher suites for old profile
		}
		log.Warn("TLSConfig: using 'old' profile, which is not recommended")
	}

	return c
}
