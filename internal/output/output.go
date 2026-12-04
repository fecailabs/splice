package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/fecailabs/splice/internal/scan"
)

type Writer struct {
	target io.Writer
	color  bool
	json   bool
}

func New(target io.Writer, color, asJSON bool) *Writer {
	return &Writer{target: target, color: color, json: asJSON}
}

func (w *Writer) Report(findings []scan.Finding) error {
	if w.json {
		encoder := json.NewEncoder(w.target)
		encoder.SetIndent("", "  ")
		return encoder.Encode(findings)
	}
	for _, item := range findings {
		fmt.Fprintf(w.target, "%s %s\n", w.tag(), item.URL)
		where := item.Where
		if item.Param != "" {
			where = item.Param + " (" + item.Where + ")"
		}
		fmt.Fprintf(w.target, "    %s injected header %s\n", where, item.Injected)
		fmt.Fprintf(w.target, "    payload %s\n", item.Payload)
	}
	return nil
}

func (w *Writer) Summary(count, targets int) {
	fmt.Fprintf(w.target, "%d finding(s) across %d target(s)\n", count, targets)
}

func (w *Writer) tag() string {
	if !w.color {
		return "[CRLF]"
	}
	return "\x1b[34m[CRLF]\x1b[0m"
}
