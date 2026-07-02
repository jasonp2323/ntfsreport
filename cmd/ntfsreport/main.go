package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"ntfsreport/internal/acl"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "Print the version and exit")
	explicitOnly := flag.Bool("explicit-only", false, "Only report non-inherited (explicit) permissions")
	maxDepth := flag.Int("max-depth", 0, "Limit folder recursion depth (0 = unlimited)")
	workers := flag.Int("workers", 0, "Number of concurrent ACL readers (0 = auto, 4x CPU)")
	verbose := flag.Bool("verbose", false, "Show every per-folder warning on the console")
	quiet := flag.Bool("quiet", false, "Suppress progress; show only the final result")
	logPath := flag.String("log", "", "Write a detailed timestamped log to this file")
	ignorePath := flag.String("i", "", "Path to a text file of identities to omit from output (one per line)")
	debug := flag.Bool("debug", false, "Log each folder path before it is walked/read (for diagnosing crashes)")
	split := flag.Int("split", 0, "Max data rows per output file; starts numbered files (report_1.csv, ...). 0 = single file. Use 1000000 to stay under Excel's limit")

	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: ntfsreport [flags] <root-path> <output.csv>")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Flags:")
		flag.PrintDefaults()
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Example:")
		fmt.Fprintln(os.Stderr, "  ntfsreport --explicit-only --log scan.log C:\\Shares\\Data report.csv")
	}

	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	if flag.NArg() < 2 {
		flag.Usage()
		os.Exit(1)
	}

	rootPath := flag.Arg(0)
	outputPath := flag.Arg(1)

	verbosity := acl.Normal
	switch {
	case *verbose:
		verbosity = acl.Verbose
	case *quiet:
		verbosity = acl.Quiet
	}

	logger, err := acl.NewLogger(*logPath, verbosity, *debug)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer logger.Close()

	opts := acl.Options{
		ExplicitOnly: *explicitOnly,
		MaxDepth:     *maxDepth,
		Workers:      *workers,
		Split:        *split,
	}

	if *ignorePath != "" {
		ignore, err := acl.LoadIgnoreList(*ignorePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		opts.Ignore = ignore
	}

	logger.Info("Scanning: %s", rootPath)
	if opts.ExplicitOnly {
		logger.Info("Mode: Explicit permissions only")
	}
	if opts.MaxDepth > 0 {
		logger.Info("Max depth: %d", opts.MaxDepth)
	}
	if opts.Workers > 0 {
		logger.Info("Workers: %d", opts.Workers)
	}
	if opts.Split > 0 {
		logger.Info("Split: %d rows per file", opts.Split)
	}
	if *logPath != "" {
		logger.Info("Log file: %s", *logPath)
	}
	if opts.Ignore.Len() > 0 {
		logger.Info("Ignoring %d identities from: %s", opts.Ignore.Len(), *ignorePath)
	}

	start := time.Now()
	folders, rows, files, err := acl.Scan(rootPath, outputPath, opts, logger)
	if err != nil {
		logger.Result("Error: %v", err)
		os.Exit(1)
	}

	logger.Result("Scanned %d folders, wrote %d permission entries (%d warnings) in %s",
		folders, rows, logger.Warnings(), time.Since(start).Round(time.Second))
	if len(files) == 1 {
		logger.Result("Report saved to: %s", files[0])
	} else {
		logger.Result("Report saved to %d files:", len(files))
		for _, name := range files {
			logger.Result("  %s", name)
		}
	}
}
