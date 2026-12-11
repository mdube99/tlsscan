package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"tls-scan/internal/report"
	"tls-scan/internal/scan"
)

const version = "0.1.0"

type config struct {
	listFile          string
	port              string
	sni               string
	timeout           time.Duration
	concurrency       int
	cipherConcurrency int
	caFile            string
	jsonOutput        bool
	outputFile        string
	noColor           bool
	showAllCiphers    bool
	showVulnCiphers   bool
	showVersion       bool
	vulns             bool
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cfg, rawTargets, err := parseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		return 3
	}
	if cfg.showVersion {
		if _, err := fmt.Printf("tlsscan %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH); err != nil {
			fmt.Fprintln(os.Stderr, "error writing output:", err)
			return 3
		}
		return 0
	}

	inputs, err := collectInputs(rawTargets, cfg.listFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 3
	}
	targets, err := scan.ParseTargets(inputs, cfg.port, cfg.sni)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 3
	}

	scanOptions := scan.Options{
		Timeout:           cfg.timeout,
		Concurrency:       cfg.concurrency,
		CipherConcurrency: cfg.cipherConcurrency,
		CAFile:            cfg.caFile,
		VulnScan:          cfg.vulns,
	}
	results := scan.Run(targets, scanOptions)

	if cfg.jsonOutput {
		if err := report.WriteJSON(os.Stdout, results); err != nil {
			fmt.Fprintln(os.Stderr, "error writing JSON:", err)
			return 3
		}
	} else {
		reporter := report.NewTerminal(os.Stdout, cfg.noColor, cfg.showAllCiphers, cfg.showVulnCiphers)
		if err := reporter.Write(results); err != nil {
			fmt.Fprintln(os.Stderr, "error writing terminal report:", err)
			return 3
		}
	}

	if cfg.outputFile != "" {
		if err := writeJSONFile(cfg.outputFile, results); err != nil {
			fmt.Fprintln(os.Stderr, "error writing output file:", err)
			return 3
		}
	}

	for _, result := range results {
		if result.Error != "" {
			return 2
		}
	}
	return 0
}

func parseFlags(args []string) (config, []string, error) {
	var cfg config
	flags := flag.NewFlagSet("tlsscan", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)

	flags.StringVar(&cfg.listFile, "list", "", "read targets from file")
	flags.StringVar(&cfg.listFile, "l", "", "read targets from file")
	flags.StringVar(&cfg.port, "port", "443", "default target port")
	flags.StringVar(&cfg.port, "p", "443", "default target port")
	flags.StringVar(&cfg.sni, "sni", "", "override TLS server name")
	flags.DurationVar(&cfg.timeout, "timeout", 5*time.Second, "timeout per TLS operation")
	flags.IntVar(&cfg.concurrency, "concurrency", 16, "targets scanned in parallel")
	flags.IntVar(&cfg.cipherConcurrency, "cipher-concurrency", 200, "maximum concurrent cipher probes per target")
	flags.StringVar(&cfg.caFile, "ca-file", "", "additional trusted CA bundle")
	flags.BoolVar(&cfg.jsonOutput, "json", false, "write JSON to stdout")
	flags.StringVar(&cfg.outputFile, "output", "", "also write JSON to file")
	flags.StringVar(&cfg.outputFile, "o", "", "also write JSON to file")
	flags.BoolVar(&cfg.noColor, "no-color", false, "disable terminal colors")
	flags.BoolVar(&cfg.showAllCiphers, "show-all-ciphers", false, "list every accepted cipher")
	flags.BoolVar(&cfg.showVulnCiphers, "show-vuln-ciphers", false, "list the specific ciphers behind each vulnerable finding")
	flags.BoolVar(&cfg.showVersion, "version", false, "show version")
	flags.BoolVar(&cfg.vulns, "vulns", true, "run TLS vulnerability probes")

	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: tlsscan [options] host[:port] ...")
		fmt.Fprintln(flags.Output(), "       cat hosts.txt | tlsscan [options]")
		fmt.Fprintln(flags.Output(), "\nChecks accepted TLS versions and ciphers, CBC exposure, and certificate validity.")
		fmt.Fprintln(flags.Output(), "\nOptions:")
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		return cfg, nil, err
	}
	if cfg.timeout < time.Second {
		return cfg, nil, errors.New("timeout must be at least 1s")
	}
	if cfg.concurrency < 1 {
		return cfg, nil, errors.New("concurrency must be at least 1")
	}
	if cfg.cipherConcurrency < 1 {
		return cfg, nil, errors.New("cipher concurrency must be at least 1")
	}
	return cfg, flags.Args(), nil
}

func collectInputs(args []string, listFile string) ([]string, error) {
	inputs := append([]string(nil), args...)
	if listFile != "" {
		file, err := os.Open(listFile)
		if err != nil {
			return nil, fmt.Errorf("open target list: %w", err)
		}
		defer file.Close()
		fromFile, err := readTargetLines(file)
		if err != nil {
			return nil, fmt.Errorf("read target list: %w", err)
		}
		inputs = append(inputs, fromFile...)
	}

	if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice == 0 {
		fromStdin, err := readTargetLines(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		inputs = append(inputs, fromStdin...)
	}
	if len(inputs) == 0 {
		return nil, errors.New("no targets supplied")
	}
	return inputs, nil
}

func readTargetLines(file *os.File) ([]string, error) {
	var targets []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line != "" {
			targets = append(targets, line)
		}
	}
	return targets, scanner.Err()
}

func writeJSONFile(path string, results []scan.Result) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	writeErr := report.WriteJSON(file, results)
	closeErr := file.Close()
	return errors.Join(writeErr, closeErr)
}
