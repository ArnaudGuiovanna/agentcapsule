package controlplane

import "testing"

// A redirect URI's origin is what a browser sends in Origin from a page of
// that site: https, the lowercase ASCII host, the port unless 443 (SDK-01).
func TestApplicationOriginOfARedirectURI(t *testing.T) {
	for uri, want := range map[string]string{
		"https://monapp.example.test/callback":        "https://monapp.example.test",
		"https://MonApp.Example.TEST/callback?x":      "https://monapp.example.test",
		"https://monapp.example.test:443/cb":          "https://monapp.example.test",
		"https://monapp.example.test:8443/signin/cb":  "https://monapp.example.test:8443",
		"https://localhost:5173/cb":                   "https://localhost:5173",
		"https://[::1]:8443/cb":                       "https://[::1]:8443",
		"https://[2001:DB8::1]/cb":                    "https://[2001:db8::1]",
		"https://192.0.2.10:9000/cb":                  "https://192.0.2.10:9000",
		"http://monapp.example.test/callback":         "",
		"https://bücher.example.test/cb":              "",
		"https://monapp.example.test:0/cb":            "",
		"https://monapp.example.test:65536/cb":        "",
		"https://monapp.example.test:08443/cb":        "",
		"https://user@monapp.example.test/cb":         "",
		"https://monapp.example.test%2f.evil.test/cb": "",
		"https:///cb":                                   "",
		"not a url":                                     "",
		"https://monapp.example.test:8443:1/cb":         "",
		"https://monapp_example.test/cb":                "",
		"https://-monapp.example.test/cb":               "",
		"https://monapp.example.test./cb":               "",
		"https://monapp..example.test/cb":               "",
		"https://xn--bcher-kva.example.test/callback":   "https://xn--bcher-kva.example.test",
		"https://monapp.example.test/cb#fragment":       "https://monapp.example.test",
		"https://monapp.example.test/cb/with/more/path": "https://monapp.example.test",
	} {
		got, ok := applicationOrigin(uri)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", uri, got, ok, want)
		}
	}
}
