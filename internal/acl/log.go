package acl

import (
	"fmt"
	"log"
	"os"
	"sync/atomic"
)

// Verbosity controls how much is printed to the console. The log file (when
// enabled) always receives everything regardless of this setting.
type Verbosity int

const (
	// Quiet prints only the final result and fatal errors.
	Quiet Verbosity = iota
	// Normal prints progress and configuration as well.
	Normal
	// Verbose additionally prints every per-folder warning to the console.
	Verbose
)

// Logger fans messages out to the console (honoring Verbosity) and, optionally,
// to a log file (which always receives everything). It is safe for concurrent
// use: the underlying log.Logger and atomic counter handle synchronization.
type Logger struct {
	file      *os.File
	fileLog   *log.Logger // nil when no log file is configured
	verbosity Verbosity
	debug     bool
	warnings  int64 // atomic
}

// NewLogger creates a Logger. If logPath is non-empty, a timestamped log file is
// created (and truncated) at that path. When debug is true, Debug messages are
// emitted (always to the log file, and to the console at Verbose verbosity).
func NewLogger(logPath string, verbosity Verbosity, debug bool) (*Logger, error) {
	l := &Logger{verbosity: verbosity, debug: debug}
	if logPath != "" {
		f, err := os.Create(logPath)
		if err != nil {
			return nil, fmt.Errorf("could not create log file: %w", err)
		}
		l.file = f
		l.fileLog = log.New(f, "", log.LstdFlags)
	}
	return l, nil
}

// Warn records a per-folder problem. It is always written to the log file and
// counted; it is shown on the console only at Verbose verbosity.
func (l *Logger) Warn(format string, args ...any) {
	atomic.AddInt64(&l.warnings, 1)
	msg := fmt.Sprintf(format, args...)
	if l.fileLog != nil {
		l.fileLog.Println("WARN: " + msg)
	}
	if l.verbosity >= Verbose {
		fmt.Fprintln(os.Stderr, "Warning: "+msg)
	}
}

// Info reports progress or configuration. It is always written to the log file
// and shown on the console at Normal verbosity or above.
func (l *Logger) Info(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if l.fileLog != nil {
		l.fileLog.Println("INFO: " + msg)
	}
	if l.verbosity >= Normal {
		fmt.Fprintln(os.Stderr, msg)
	}
}

// Result reports the final outcome. It is always written to the log file and
// always shown on the console (even when Quiet), on stdout.
func (l *Logger) Result(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if l.fileLog != nil {
		l.fileLog.Println("RESULT: " + msg)
	}
	fmt.Fprintln(os.Stdout, msg)
}

// Debug logs a low-level trace message when debug mode is on. It writes to the
// log file unbuffered, so the last Debug line before an abrupt crash identifies
// exactly which path was being processed.
func (l *Logger) Debug(format string, args ...any) {
	if !l.debug {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if l.fileLog != nil {
		l.fileLog.Println("DEBUG: " + msg)
	}
	if l.verbosity >= Verbose {
		fmt.Fprintln(os.Stderr, "DEBUG: "+msg)
	}
}

// Warnings returns the number of warnings emitted so far.
func (l *Logger) Warnings() int64 { return atomic.LoadInt64(&l.warnings) }

// Close closes the underlying log file, if any.
func (l *Logger) Close() error {
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}
