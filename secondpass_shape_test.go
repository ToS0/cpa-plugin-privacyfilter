package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/rheodev/cpa-plugin-privacyfilter/internal/fixtures"
)

// The hook after authentication walks the output of the first pass over the
// table the first pass bound, and by contract that output stays byte for
// byte. It does not where the first pass changed the shape of a token: a
// bare path whose first segment carries a dot is a host or a module path to
// bareShape and no path, the term inside that segment is replaced, and the
// pseudonym has no dot. The second pass reads the same token as a bare path
// with a file extension and replaces the segments the first pass left.
//
// Open finding, see BEFUNDE: the test skips itself until
// PRIVACYFILTER_OPEN_FINDINGS is set.
func TestSecondPass_FindsNoPathTheFirstPassLeft(t *testing.T) {
	skipOpenFinding(t)
	host := "athene" + ".lan"
	for i, text := range []string{host + "/dir/sub/file.txt", "backup-" + host + "/x/y.tar"} {
		p := newPseudoPlugin(t, nil)
		req := fixtures.Request(fixtures.SessionA)
		req["system"] = []any{map[string]any{"type": "text", "text": text}}
		req["messages"] = []any{map[string]any{"role": "user", "content": "hallo"}}
		delete(req, "tools")
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("req-second-shape-%d", i)
		first := beforeAuth(t, p, id, body).Body
		if first == nil {
			t.Fatalf("%q: the first pass replaced nothing", text)
		}
		if second := afterAuth(t, p, id, first).Body; second != nil && !bytes.Equal(second, first) {
			t.Errorf("%q: the second pass changed the output of the first\n first  %s\n second %s",
				text, systemText(first), systemText(second))
		}
	}
}

// systemText returns the text of the first system block of body.
func systemText(body []byte) string {
	var m struct {
		System []struct {
			Text string `json:"text"`
		} `json:"system"`
	}
	if json.Unmarshal(body, &m) != nil || len(m.System) == 0 {
		return "?"
	}
	return m.System[0].Text
}
