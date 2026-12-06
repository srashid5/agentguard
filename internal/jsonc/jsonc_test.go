package jsonc

import "testing"

func TestUnmarshalJSONC(t *testing.T) {
	in := []byte(`{
	  // line comment
	  "url": "https://example.com/a//b", /* block */
	  "s": "has \"quote\" and // not a comment",
	  "arr": [1, 2, 3,],
	  "obj": {"a": 1,},
	}`)
	var v map[string]any
	if err := Unmarshal(in, &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if v["url"] != "https://example.com/a//b" {
		t.Errorf("url mangled: %v", v["url"])
	}
	if v["s"] != `has "quote" and // not a comment` {
		t.Errorf("string mangled: %v", v["s"])
	}
	if len(v["arr"].([]any)) != 3 {
		t.Errorf("arr: %v", v["arr"])
	}
}
