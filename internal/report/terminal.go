package report

import (
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"tls-scan/internal/scan"
	"tls-scan/internal/vuln"

	"golang.org/x/term"
)

const (
	green           = "\x1b[32m"
	yellow          = "\x1b[33m"
	red             = "\x1b[31m"
	cyan            = "\x1b[36m"
	bold            = "\x1b[1m"
	dim             = "\x1b[2m"
	reset           = "\x1b[0m"
	progressMessage = "Analyzing TLS configuration..."
)

type Terminal struct {
	writer          *trackingWriter
	color           bool
	interactive     bool
	showAllCiphers  bool
	showVulnCiphers bool
	progressActive  bool
	started         bool
}

func NewTerminal(writer io.Writer, noColor, showAllCiphers, showVulnCiphers bool) *Terminal {
	interactive := isTerminal(writer)
	return &Terminal{
		writer:          &trackingWriter{writer: writer},
		color:           !noColor && os.Getenv("NO_COLOR") == "" && interactive,
		interactive:     interactive,
		showAllCiphers:  showAllCiphers,
		showVulnCiphers: showVulnCiphers,
	}
}

func (terminal *Terminal) Write(results []scan.Result) error {
	for _, result := range results {
		terminal.Begin(result.Target)
		terminal.WriteResult(result)
	}
	return terminal.writer.err
}

func (terminal *Terminal) Begin(target scan.Target) error {
	terminal.clearProgress()
	if terminal.started {
		fmt.Fprintln(terminal.writer)
	}
	terminal.started = true
	fmt.Fprintf(terminal.writer, "%sTLS SCAN  %s%s\n", terminal.style(bold+cyan), net.JoinHostPort(target.Host, target.Port), terminal.style(reset))
	fmt.Fprintln(terminal.writer, terminal.style(dim)+strings.Repeat("─", 64)+terminal.style(reset))
	if terminal.interactive {
		fmt.Fprint(terminal.writer, terminal.style(dim)+progressMessage+terminal.style(reset))
		terminal.progressActive = true
	}
	return terminal.writer.err
}

func (terminal *Terminal) WriteResult(result scan.Result) error {
	terminal.clearProgress()
	terminal.writeResult(result)
	return terminal.writer.err
}

func (terminal *Terminal) clearProgress() {
	if terminal.progressActive {
		fmt.Fprint(terminal.writer, "\r"+strings.Repeat(" ", len(progressMessage))+"\r")
		terminal.progressActive = false
	}
}

type trackingWriter struct {
	writer io.Writer
	err    error
}

func (writer *trackingWriter) Write(data []byte) (int, error) {
	if writer.err != nil {
		return 0, writer.err
	}
	written, err := writer.writer.Write(data)
	if err != nil {
		writer.err = err
	}
	return written, err
}

func isTerminal(writer io.Writer) bool {
	file, ok := writer.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(file.Fd()))
}

func (terminal *Terminal) writeResult(result scan.Result) {
	if result.Error != "" {
		terminal.row("Status", terminal.bad("FAILED"))
		terminal.row("Error", result.Error)
		terminal.row("Duration", formatDuration(result.Duration))
		return
	}

	terminal.row("Endpoint", net.JoinHostPort(result.IP, result.Target.Port))
	terminal.row("SNI", valueOrDash(result.Target.SNI))
	terminal.row("TLS engine", valueOrDash(result.TLSConnection))
	terminal.row("Duration", formatDuration(result.Duration))

	terminal.heading("PROTOCOLS")
	for _, protocol := range result.Protocols {
		terminal.protocolRow(protocol)
		if protocol.Detected && protocol.CipherCoverage == "unavailable" {
			terminal.statusRow("WARN", "", protocol.Name+" cipher enumeration unavailable")
		} else if protocol.CipherCoverage == "limited_to_supported_client_suites" {
			terminal.statusRow("WARN", "", protocol.Name+" tested against three client-supported suites")
		}
	}

	terminal.heading("CIPHER POSTURE")
	terminal.row("Negotiated", valueOrDash(result.NegotiatedCipher)+protocolSuffix(result.NegotiatedVersion))
	terminal.row("Accepted", fmt.Sprintf("%d", len(result.Ciphers)))
	terminal.row("Weak", terminal.count(result.Summary.WeakCiphers, true))
	terminal.row("Insecure", terminal.count(result.Summary.InsecureCiphers, true))
	terminal.row("Unknown", terminal.count(result.Summary.UnknownCiphers, false))
	terminal.row("CBC", terminal.count(result.Summary.CBCCiphers, true))

	cipherNameWidth := cipherNameWidth(result.Ciphers)
	cbc := filterCiphers(result.Ciphers, func(cipher scan.Cipher) bool { return cipher.CBC })
	terminal.cipherSection("CBC CIPHERS", cbc, "No accepted CBC ciphers", cipherNameWidth)

	risky := filterCiphers(result.Ciphers, func(cipher scan.Cipher) bool {
		return !cipher.CBC && (cipher.Classification == scan.CipherWeak || cipher.Classification == scan.CipherInsecure)
	})
	terminal.cipherSection("OTHER WEAK CIPHERS", risky, "No other weak or insecure ciphers", cipherNameWidth)

	if terminal.showAllCiphers {
		terminal.cipherSection("ALL ACCEPTED CIPHERS", result.Ciphers, "No ciphers enumerated", cipherNameWidth)
	}

	terminal.heading("CERTIFICATE")
	if result.Certificate == nil {
		terminal.statusRow("WARN", "Certificate", "not available")
	} else {
		certificate := result.Certificate
		terminal.row("Subject", certificate.Subject)
		terminal.row("Issuer", certificate.Issuer)
		terminal.row("Valid from", certificate.NotBefore.UTC().Format(time.RFC3339))
		terminal.row("Valid until", certificate.NotAfter.UTC().Format(time.RFC3339))
		terminal.certificateStatus("Expired", certificate.Expired, validityMessage(certificate))
		terminal.certificateStatus("Not yet valid", certificate.NotYetValid, boolMessage(certificate.NotYetValid))
		terminal.certificateStatus("Self-signed", certificate.SelfSigned, boolMessage(certificate.SelfSigned))
		terminal.certificateStatus("Hostname mismatch", certificate.HostnameMismatch, boolMessage(certificate.HostnameMismatch))
		if certificate.Trusted {
			terminal.statusRow("PASS", "Trust chain", "trusted by configured roots")
		} else {
			terminal.statusRow("FAIL", "Trust chain", certificate.TrustError)
		}
	}

	if len(result.Vulnerabilities) > 0 {
		terminal.heading("VULNERABILITIES")
		for _, finding := range result.Vulnerabilities {
			terminal.vulnRow(finding)
		}
	}

	terminal.heading("SUMMARY")
	parts := []string{
		plural(result.Summary.CertificateFailures, "certificate failure"),
		plural(result.Summary.LegacyProtocols, "legacy protocol"),
		plural(result.Summary.WeakCiphers+result.Summary.InsecureCiphers, "weak cipher"),
		plural(result.Summary.CBCCiphers, "CBC cipher"),
	}
	fmt.Fprintln(terminal.writer, strings.Join(parts, " · "))
	if len(result.Limitations) > 0 {
		terminal.heading("COVERAGE NOTES")
		for _, limitation := range result.Limitations {
			terminal.statusRow("INFO", "", limitation)
		}
	}
}

func (terminal *Terminal) protocolRow(protocol scan.Protocol) {
	status := "UNSUPPORTED"
	annotation := ""
	style := dim
	if protocol.Detected {
		status = "SUPPORTED"
		style = green
		if protocol.Legacy {
			style = red
			annotation = terminal.bad("LEGACY")
		}
	}
	padded := fmt.Sprintf("%-12s", status)
	fmt.Fprintf(terminal.writer, "%s %-13s %s\n", terminal.style(style)+padded+terminal.style(reset), protocol.Name, annotation)
}

func (terminal *Terminal) cipherSection(title string, ciphers []scan.Cipher, emptyMessage string, nameWidth int) {
	terminal.heading(title)
	if len(ciphers) == 0 {
		terminal.statusRow("INFO", "", strings.Replace(emptyMessage, "No accepted", "No detected", 1))
		return
	}
	grouped := make(map[string][]scan.Cipher)
	var protocols []string
	for _, cipher := range ciphers {
		if _, exists := grouped[cipher.Protocol]; !exists {
			protocols = append(protocols, cipher.Protocol)
		}
		grouped[cipher.Protocol] = append(grouped[cipher.Protocol], cipher)
	}
	sort.Strings(protocols)
	for _, protocol := range protocols {
		fmt.Fprintf(terminal.writer, "%s%s%s\n", terminal.style(bold), protocol, terminal.style(reset))
		for _, cipher := range grouped[protocol] {
			status := "PASS"
			if cipher.CBC || cipher.Classification == scan.CipherWeak || cipher.Classification == scan.CipherInsecure {
				status = "FAIL"
			} else if cipher.Classification == scan.CipherUnknown {
				status = "WARN"
			}
			terminal.cipherRow(status, cipher.Name, string(cipher.Classification), nameWidth)
		}
	}
}

func (terminal *Terminal) cipherRow(status, name, classification string, nameWidth int) {
	paddedStatus := fmt.Sprintf("%-6s", status)
	switch status {
	case "PASS":
		paddedStatus = terminal.good(paddedStatus)
	case "FAIL":
		paddedStatus = terminal.bad(paddedStatus)
	case "WARN":
		paddedStatus = terminal.warn(paddedStatus)
	default:
		paddedStatus = terminal.style(dim) + paddedStatus + terminal.style(reset)
	}
	fmt.Fprintf(terminal.writer, "%s %-*s [%s]\n", paddedStatus, nameWidth, name, classification)
}

func cipherNameWidth(ciphers []scan.Cipher) int {
	width := len("CIPHER")
	for _, cipher := range ciphers {
		if len(cipher.Name) > width {
			width = len(cipher.Name)
		}
	}
	return width
}

func (terminal *Terminal) heading(value string) {
	fmt.Fprintf(terminal.writer, "\n%s%s%s\n", terminal.style(bold), value, terminal.style(reset))
}

func (terminal *Terminal) row(label, value string) {
	fmt.Fprintf(terminal.writer, "%-20s %s\n", label, value)
}

func (terminal *Terminal) statusRow(status, label, value string) {
	padded := fmt.Sprintf("%-6s", status)
	formatted := padded
	switch status {
	case "PASS":
		formatted = terminal.good(padded)
	case "FAIL":
		formatted = terminal.bad(padded)
	case "WARN":
		formatted = terminal.warn(padded)
	default:
		formatted = terminal.style(dim) + padded + terminal.style(reset)
	}
	if label == "" {
		fmt.Fprintf(terminal.writer, "%s %s\n", formatted, value)
		return
	}
	fmt.Fprintf(terminal.writer, "%s %-13s %s\n", formatted, label, value)
}

func (terminal *Terminal) vulnRow(finding vuln.Finding) {
	label := "N/A"
	formatted := terminal.style(dim) + fmt.Sprintf("%-6s", label) + terminal.style(reset)
	switch finding.Status {
	case "vulnerable":
		label = "VULN"
		formatted = terminal.bad(fmt.Sprintf("%-6s", label))
	case "not_vulnerable":
		label = "OK"
		formatted = terminal.good(fmt.Sprintf("%-6s", label))
	case "not_tested":
		label = "N/A"
		formatted = terminal.style(dim) + fmt.Sprintf("%-6s", label) + terminal.style(reset)
	}
	detail := ""
	if finding.Detail != "" {
		detail = ": " + finding.Detail
	}
	fmt.Fprintf(terminal.writer, "%s %s%s\n", formatted, finding.Name, detail)
	if terminal.showVulnCiphers {
		for _, cipher := range finding.Ciphers {
			fmt.Fprintf(terminal.writer, "%s         - %s%s\n", terminal.style(dim), cipher, terminal.style(reset))
		}
	}
}

func (terminal *Terminal) certificateStatus(label string, failed bool, message string) {
	if failed {
		terminal.statusRow("FAIL", label, message)
	} else {
		terminal.statusRow("PASS", label, message)
	}
}

func (terminal *Terminal) count(value int, failure bool) string {
	text := fmt.Sprintf("%d", value)
	if value == 0 {
		return terminal.good(text)
	}
	if failure {
		return terminal.bad(text)
	}
	return terminal.warn(text)
}

func (terminal *Terminal) good(value string) string {
	return terminal.style(green) + value + terminal.style(reset)
}
func (terminal *Terminal) bad(value string) string {
	return terminal.style(red) + value + terminal.style(reset)
}
func (terminal *Terminal) warn(value string) string {
	return terminal.style(yellow) + value + terminal.style(reset)
}

func (terminal *Terminal) style(code string) string {
	if !terminal.color {
		return ""
	}
	return code
}

func filterCiphers(ciphers []scan.Cipher, keep func(scan.Cipher) bool) []scan.Cipher {
	var filtered []scan.Cipher
	for _, cipher := range ciphers {
		if keep(cipher) {
			filtered = append(filtered, cipher)
		}
	}
	return filtered
}

func validityMessage(certificate *scan.Certificate) string {
	if !certificate.Expired {
		return "No"
	}
	days := int(time.Since(certificate.NotAfter).Hours() / 24)
	return fmt.Sprintf("Yes (%d days ago)", days)
}

func boolMessage(value bool) string {
	if value {
		return "Yes"
	}
	return "No"
}

func valueOrDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func formatDuration(value time.Duration) string {
	if value <= 0 {
		return "-"
	}
	return value.Round(time.Millisecond).String()
}

func protocolSuffix(protocol string) string {
	if protocol == "" {
		return ""
	}
	return " (" + protocol + ")"
}

func plural(value int, singular string) string {
	if value == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %ss", value, singular)
}
