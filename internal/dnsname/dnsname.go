package dnsname

// Equal reports whether two DNS names match, folding ASCII letters only.
func Equal(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// Within reports whether host is domain or one of its subdomains.
func Within(host, domain string) bool {
	if domain == "" || len(host) < len(domain) {
		return false
	}
	start := len(host) - len(domain)
	return (start == 0 || host[start-1] == '.') && Equal(host[start:], domain)
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
