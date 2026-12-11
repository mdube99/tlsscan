# tlsscan

`tlsscan` is a focused TLS configuration scanner powered by the
[ProjectDiscovery tlsx](https://github.com/projectdiscovery/tlsx) Go library.
It provides a readable, report-oriented view of:

- accepted SSL/TLS versions
- accepted ciphers grouped by protocol
- weak and insecure cipher classifications
- every accepted CBC cipher
- certificate validity dates and expiration
- self-signed, hostname mismatch, and system trust-store validation

Targets are scanned concurrently (16 at a time by default; see
`--concurrency`), and cipher probes within a target also run concurrently.
Reports are still emitted one at a time, in input order, so their output
never interleaves.

It intentionally does not claim full `testssl.sh` feature parity or produce a
security grade. The report only describes checks the scanner actually performs.
TLS 1.3 cipher probing covers the three suites implemented by the bundled client
stack; JSON and terminal output label this coverage as limited. TLS 1.3 has no
CBC suites, so this limitation does not affect CBC exposure detection.

Because the public tlsx API does not expose individual enumeration probe errors,
the report uses **detected** rather than **supported** for protocols and ciphers.
An absent result is not represented as proof that a server rejected a feature.

## Build

Go 1.25 or a Go installation with automatic toolchain selection is required.

```bash
go build -o tlsscan ./cmd/tlsscan
```

## Usage

```bash
tlsscan example.com
tlsscan example.com:8443
tlsscan example.com other.example.com
tlsscan --list hosts.txt
cat hosts.txt | tlsscan
```

Write structured JSON to stdout. JSON always uses a stable envelope containing
`schema_version` and a `results` array, even for one target:

```bash
tlsscan --json example.com
```

Keep the terminal report and also write JSON to a file:

```bash
tlsscan --output result.json example.com
```

Show every accepted cipher rather than only CBC and other weak ciphers:

```bash
tlsscan --show-all-ciphers example.com
```

List the specific ciphers behind each vulnerable finding under the
finding in the terminal `VULNERABILITIES` section:

```bash
tlsscan --show-vuln-ciphers example.com
```

Add private trust roots:

```bash
tlsscan --ca-file internal-roots.pem internal.example.com
```

Run `tlsscan --help` for all options.

Protocol rows use explicit statuses:

- `SUPPORTED` in green for modern TLS versions
- `SUPPORTED ... LEGACY` in red for SSL 3.0, TLS 1.0, and TLS 1.1
- `UNSUPPORTED` in dim text when a version is not detected

## Vulnerability checks

With `--vulns` (the default), `tlsscan` also runs TLS vulnerability
probes and reports them in a `VULNERABILITIES` section (and in the JSON
`vulnerabilities` field). Implemented checks are Heartbleed, CCS
injection, CRIME, DROWN/SSLv2, secure renegotiation, Fallback SCSV,
BEAST, POODLE, SWEET32, RC4, FREAK, LOGJAM (including DH modulus size),
Winshock, NULL/anonymous ciphers, 3DES/IDEA ciphers, and LUCKY13
potential (CBC with TLS 1.0/1.1; the statistical oracle itself is not
executed). ROBOT, ticketbleed, client-initiated renegotiation, and
BREACH are reported as not_tested rather than silently omitted.

The raw probes run concurrently with the TLS scan, so they add little
time. This is not full `testssl.sh` parity: only the checks listed
above are performed, and the report only describes checks the scanner
actually performs.

Disable vulnerability probing with `--vulns=false` to restore the
previous output without a `vulnerabilities` field or section.

JSON `vulnerabilities[]` entries for cipher-based findings include a
structured `ciphers` array naming the specific cipher suites behind
each finding (for example BEAST, RC4, SWEET32, and 3DES/IDEA), intended
for use in client reports. Each finding's `detail` is a short human
summary; the `ciphers` array carries the exact suite names. JSON always
carries the structured ciphers — `--show-vuln-ciphers` only controls
whether the terminal report also lists them under each finding.

## Performance

- `--concurrency` (default 16): targets scanned in parallel.
- `--cipher-concurrency` (default 200): maximum concurrent cipher probes per
  target.

Cipher discovery first probes the common suites concurrently, then offers the
server the remaining suite space and records the suite it selects, repeating
until no remaining suite is accepted. This finds the same accepted set as
probing every suite individually, but usually needs one or two handshakes
instead of hundreds. Adjust the concurrency flags for large target lists or
constrained networks and bandwidth.

## Exit Codes

| Code | Meaning |
|---:|---|
| 0 | Scan completed, regardless of security findings |
| 2 | One or more targets could not be scanned completely |
| 3 | Invalid invocation or output failure |

## Privacy

The scanner connects directly to supplied targets. Certificate trust uses the
local system trust store and optional local CA files. It does not upload scan
results or perform certificate revocation downloads.
