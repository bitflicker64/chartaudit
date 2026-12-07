// Package report prints the results and decides whether CI should fail.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/bitflicker64/chartaudit/internal/registry"
)

// Disclaimer goes under every report, so nobody reads "yes" as "verified".
const Disclaimer = "Signatures and attestations are checked for presence only. Signer identity is NOT verified."

// Image is one image's results plus who uses it.
type Image struct {
	registry.Result
	UsedBy []string `json:"usedBy"`
}

// Report is one whole run.
type Report struct {
	Chart   string  `json:"chart"`
	Version string  `json:"version"`
	Images  []Image `json:"images"`
}

// Policy is what --fail-on asked for.
type Policy struct {
	Unpinned, Unsigned bool
}

// ParsePolicy rejects anything it doesn't know. A typo that silently passes CI
// is the worst outcome here.
func ParsePolicy(items []string) (Policy, error) {
	var p Policy
	for _, item := range items {
		switch strings.TrimSpace(item) {
		case "unpinned":
			p.Unpinned = true
		case "unsigned":
			p.Unsigned = true
		case "":
		default:
			return p, fmt.Errorf("unknown --fail-on value %q (want unpinned or unsigned)", item)
		}
	}
	return p, nil
}

// Violations lists what broke. "unknown" also fails the unsigned rule: if we
// couldn't check, the build shouldn't go green.
func (p Policy) Violations(r Report) []string {
	var out []string
	for _, img := range r.Images {
		if p.Unpinned && img.Pin != registry.PinDigest {
			out = append(out, "unpinned: "+img.Image)
		}
		if p.Unsigned && img.Signature.Status != registry.Yes {
			reason := "unsigned: "
			if img.Signature.Status == registry.Unknown {
				reason = "unsigned (could not check): "
			}
			out = append(out, reason+img.Image)
		}
	}
	return out
}

// Write prints the report in the format you asked for.
func Write(w io.Writer, r Report, format string) error {
	switch format {
	case "table":
		return table(w, r)
	case "markdown":
		return markdown(w, r)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	return fmt.Errorf("unknown format %q (want table, json or markdown)", format)
}

func cell(f registry.Finding) string {
	if len(f.Sources) == 0 {
		return string(f.Status)
	}
	return fmt.Sprintf("%s (%s)", f.Status, strings.Join(f.Sources, ", "))
}

func pinCell(p registry.Pin) string {
	switch p {
	case registry.PinDigest:
		return "digest"
	case registry.PinLatest:
		return "NO (latest)"
	}
	return "NO (tag)"
}

func summary(r Report) string {
	var pinned, signed, attested, unknown int
	for _, img := range r.Images {
		if img.Pin == registry.PinDigest {
			pinned++
		}
		switch img.Signature.Status {
		case registry.Yes:
			signed++
		case registry.Unknown:
			unknown++
		}
		if img.Attestation.Status == registry.Yes {
			attested++
		}
	}
	s := fmt.Sprintf("%d images: %d pinned by digest, %d with a signature, %d with an attestation",
		len(r.Images), pinned, signed, attested)
	if unknown > 0 {
		s += fmt.Sprintf(", %d with unknown signature status", unknown)
	}
	return s
}

func table(w io.Writer, r Report) error {
	fmt.Fprintf(w, "%s %s\n\n", r.Chart, r.Version)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IMAGE\tPINNED\tSIGNATURE\tATTESTATION\tSBOM")
	for _, img := range r.Images {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", img.Image, pinCell(img.Pin),
			cell(img.Signature), cell(img.Attestation), cell(img.SBOM))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(w, "\n%s\n%s\n", summary(r), Disclaimer)
	for _, img := range r.Images {
		for _, e := range img.Errors {
			fmt.Fprintf(w, "warning: %s: %s\n", img.Image, e)
		}
	}
	return nil
}

func markdown(w io.Writer, r Report) error {
	fmt.Fprintf(w, "### chartaudit: %s %s\n\n", r.Chart, r.Version)
	fmt.Fprintln(w, "| Image | Pinned | Signature | Attestation | SBOM | Used by |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|")
	for _, img := range r.Images {
		fmt.Fprintf(w, "| `%s` | %s | %s | %s | %s | %s |\n", img.Image, pinCell(img.Pin),
			cell(img.Signature), cell(img.Attestation), cell(img.SBOM), strings.Join(img.UsedBy, "<br>"))
	}
	fmt.Fprintf(w, "\n%s. %s\n", summary(r), Disclaimer)
	for _, img := range r.Images {
		for _, e := range img.Errors {
			fmt.Fprintf(w, "\n- `%s`: %s", img.Image, e)
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

// Pins prints one pinned reference per line and hands back the images it
// couldn't pin.
func Pins(w io.Writer, r Report) (missing []string) {
	for _, img := range r.Images {
		if ref := img.PinnedRef(); ref != "" {
			fmt.Fprintln(w, ref)
		} else {
			missing = append(missing, img.Image)
		}
	}
	return missing
}
