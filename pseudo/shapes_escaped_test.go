package pseudo_test

import (
	"strings"
	"testing"

	"github.com/rheodev/cpa-plugin-privacyfilter/pseudo"
)

// In a fragment of a tool input the character in front of a token is what
// the escape sequence stands for. A token at the beginning of a line stands
// behind a backslash and the letter n, and it is a token; the same bytes as
// plain text are a word that goes on.
func TestShapedSpans_EscapedReadsEscapes(t *testing.T) {
	tok := "d-" + strings.Repeat("ab", 6)
	bs := `\`
	cases := []struct {
		name          string
		text          string
		escaped, want int
	}{
		{"line feed in front", "a" + bs + "n" + tok, 1, 0},
		{"tab in front, line feed behind", "a" + bs + "t" + tok + bs + "n", 1, 0},
		{"line feed as unicode escape", "a" + bs + "u000a" + tok, 1, 0},
		{"escaped backslash, then a line feed", "a" + bs + bs + bs + "n" + tok, 1, 0},
		{"escaped backslash, then the letter n", "a" + bs + bs + "n" + tok, 0, 0},
		{"letter as unicode escape", "a" + bs + "u00e4" + tok, 0, 0},
		{"letter in front", "xn" + tok, 0, 0},
		{"quote in front", `x "` + tok + `"`, 1, 1},
		{"at the beginning", tok + " x", 1, 1},
	}
	for _, c := range cases {
		if got := len(pseudo.ShapedSpans(c.text, true)); got != c.escaped {
			t.Errorf("%s: escaped: %d tokens in %q, want %d", c.name, got, c.text, c.escaped)
		}
		if got := len(pseudo.ShapedSpans(c.text, false)); got != c.want {
			t.Errorf("%s: plain: %d tokens in %q, want %d", c.name, got, c.text, c.want)
		}
	}
	text := "see " + tok + " and " + tok
	spans := pseudo.ShapedSpans(text, false)
	if len(spans) != 2 || text[spans[0][0]:spans[0][1]] != tok || text[spans[1][0]:spans[1][1]] != tok {
		t.Fatalf("spans = %v", spans)
	}
	if got := pseudo.ShapedTokens(text); len(got) != 2 || got[0] != tok {
		t.Fatalf("ShapedTokens = %v", got)
	}
}
