// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package sysx

import (
	"bytes"
	"testing"
)

func TestCapBuffer(t *testing.T) {
	c := &capBuffer{max: 10}
	for _, s := range []string{"12345", "6789", "abcdef", "ghi"} {
		if n, err := c.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("write %q = %d, %v", s, n, err)
		}
	}
	if got := c.buf.String(); got != "123456789a" || !c.truncated {
		t.Fatalf("kept %q, truncated %v", got, c.truncated)
	}
	small := &capBuffer{max: 10}
	small.Write(bytes.Repeat([]byte("x"), 10))
	if small.truncated {
		t.Fatal("exactly max bytes is not truncated")
	}
}
