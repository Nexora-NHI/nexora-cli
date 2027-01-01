package redact

import "regexp"

type pattern struct {
	name string
	re   *regexp.Regexp
}

var patterns = []pattern{
	// Lengths are minimums with greedy continuation: redacting trailing
	// characters of an over-long token is always safer than leaking a suffix.
	{"GH_TOKEN_CLASSIC", regexp.MustCompile(`ghp_[A-Za-z0-9]{36,}`)},
	{"GH_TOKEN_OAUTH", regexp.MustCompile(`gho_[A-Za-z0-9]{36,}`)},
	{"GH_TOKEN_SERVER", regexp.MustCompile(`ghs_[A-Za-z0-9]{36,}`)},
	{"GH_TOKEN_USER_TO_SERVER", regexp.MustCompile(`ghu_[A-Za-z0-9]{36,}`)},
	{"GH_TOKEN_REFRESH", regexp.MustCompile(`ghr_[A-Za-z0-9]{36,}`)},
	{"GH_FINE_GRAINED_PAT", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`)},
	{"AWS_ACCESS_KEY_ID", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"AWS_SECRET_KEY", regexp.MustCompile(`(?i)(aws_secret_access_key\s*=\s*"?)[A-Za-z0-9/+=]{40}"?`)},
	{"PEM_PRIVATE_KEY", regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)},
	{"SLACK_TOKEN", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
	{"GOOGLE_API_KEY", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{"STRIPE_LIVE_KEY", regexp.MustCompile(`(sk|rk)_live_[0-9A-Za-z]{16,}`)},
	{"NPM_TOKEN", regexp.MustCompile(`npm_[A-Za-z0-9]{36,}`)},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
}

func String(s string) string {
	for _, p := range patterns {
		if p.name == "AWS_SECRET_KEY" {
			s = p.re.ReplaceAllString(s, "${1}[REDACTED:AWS_SECRET_KEY]")
		} else {
			s = p.re.ReplaceAllString(s, "[REDACTED:"+p.name+"]")
		}
	}
	return s
}

func Bytes(b []byte) []byte {
	return []byte(String(string(b)))
}

func HasSecret(s string) bool {
	for _, p := range patterns {
		if p.re.MatchString(s) {
			return true
		}
	}
	return false
}
