package pagination

import (
	"encoding/json"
	"testing"
)

func TestCountEnvelope(t *testing.T) {
	b, err := json.Marshal(Count(137))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"count":137}` {
		t.Fatalf("got %s", b)
	}
}
