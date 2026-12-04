package scan

import "testing"

func TestInjectQueryRaw(t *testing.T) {
	out, ok := injectQueryRaw("https://host/a?x=1&y=2", "x", "%0d%0aX-Test%3a%201")
	if !ok {
		t.Fatal("expected injection")
	}
	want := "https://host/a?x=%0d%0aX-Test%3a%201&y=2"
	if out != want {
		t.Fatalf("want %s, got %s", want, out)
	}
}

func TestInjectQueryRawMissing(t *testing.T) {
	if _, ok := injectQueryRaw("https://host/a?x=1", "z", "payload"); ok {
		t.Fatal("did not expect injection for missing param")
	}
}

func TestInjectPathRaw(t *testing.T) {
	out, ok := injectPathRaw("https://host/app?x=1", "%0d%0aX-Test%3a%201")
	if !ok {
		t.Fatal("expected path injection")
	}
	want := "https://host/app%0d%0aX-Test%3a%201?x=1"
	if out != want {
		t.Fatalf("want %s, got %s", want, out)
	}
}

func TestInjectPathRawRoot(t *testing.T) {
	out, ok := injectPathRaw("https://host", "%0d%0aX%3a1")
	if !ok || out != "https://host/%0d%0aX%3a1" {
		t.Fatalf("want https://host/%%0d%%0aX%%3a1, got %s ok=%v", out, ok)
	}
}

func TestTextproto(t *testing.T) {
	if got := textproto("x-splice-ab12"); got != "X-Splice-Ab12" {
		t.Fatalf("want X-Splice-Ab12, got %s", got)
	}
	if got := textproto("set-cookie"); got != "Set-Cookie" {
		t.Fatalf("want Set-Cookie, got %s", got)
	}
}

func TestInjectedMatch(t *testing.T) {
	header := map[string][]string{"X-Splice-Ab12": {"splicedab12"}}
	if !injected(header, "x-splice-ab12", "splicedab12") {
		t.Fatal("expected injected match")
	}
	if injected(header, "x-splice-ab12", "other") {
		t.Fatal("did not expect match")
	}
}
