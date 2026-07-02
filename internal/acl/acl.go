package acl

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type PermissionEntry struct {
	FolderPath       string
	Identity         string
	Rights           string
	AccessType       string
	IsInherited      string
	InheritanceFlags string
}

// Options controls a scan.
type Options struct {
	ExplicitOnly bool
	MaxDepth     int         // 0 = unlimited
	Workers      int         // 0 = auto
	Ignore       *IgnoreList // identities to omit from output; nil = none
	Split        int         // max data rows per output file; 0 = single file
}

// IgnoreList holds the identities to exclude from output. Plain identities are
// matched exactly (case-insensitive) via a map; entries containing '*' are
// matched as glob patterns. All values are stored lowercased.
type IgnoreList struct {
	exact    map[string]struct{}
	patterns []string // lowercased patterns containing '*'
}

// Len reports the number of ignore rules (exact + wildcard).
func (il *IgnoreList) Len() int {
	if il == nil {
		return 0
	}
	return len(il.exact) + len(il.patterns)
}

// Match reports whether identity should be ignored. Matching is
// case-insensitive. Exact entries are checked first (O(1)); then each wildcard
// pattern is tested.
func (il *IgnoreList) Match(identity string) bool {
	if il == nil {
		return false
	}
	id := strings.ToLower(identity)
	if _, ok := il.exact[id]; ok {
		return true
	}
	for _, p := range il.patterns {
		if globMatch(p, id) {
			return true
		}
	}
	return false
}

// globMatch reports whether s matches pattern, where '*' matches any (possibly
// empty) sequence of characters. Both are assumed already lowercased.
func globMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	// First segment must be a prefix.
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	// Interior segments must appear in order.
	for _, part := range parts[1 : len(parts)-1] {
		idx := strings.Index(s, part)
		if idx < 0 {
			return false
		}
		s = s[idx+len(part):]
	}
	// Last segment must be a suffix of what remains.
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// LoadIgnoreList reads a text file of identities to exclude from the report,
// one per line. Blank lines and lines beginning with '#' are ignored. Matching
// is case-insensitive. An entry may contain '*' as a wildcard for any sequence
// of characters (e.g. "NT AUTHORITY\*" ignores every NT AUTHORITY identity);
// entries without '*' must match the CSV's Identity column exactly
// (e.g. "BUILTIN\Administrators", "NT AUTHORITY\SYSTEM", "DOMAIN\jsmith").
func LoadIgnoreList(path string) (*IgnoreList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not read ignore list: %w", err)
	}

	// Strip a leading UTF-8 BOM (e.g. from a file saved by Notepad).
	text := strings.TrimPrefix(string(data), "\uFEFF")

	il := &IgnoreList{exact: make(map[string]struct{})}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line) // also drops a trailing \r on CRLF files
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "*") {
			il.patterns = append(il.patterns, lower)
		} else {
			il.exact[lower] = struct{}{}
		}
	}
	return il, nil
}

func rightsToString(mask uint32) string {
	var rights []string

	const (
		fileReadData    = 0x0001
		fileWriteData   = 0x0002
		fileAppendData  = 0x0004
		fileReadEA      = 0x0008
		fileWriteEA     = 0x0010
		fileExecute     = 0x0020
		fileDeleteChild = 0x0040
		delete_         = 0x00010000
		readControl     = 0x00020000
		writeDAC        = 0x00040000
		writeOwner      = 0x00080000
		genericAll      = 0x10000000
	)

	if mask == 0x1F01FF {
		return "FullControl"
	}
	if mask&genericAll != 0 {
		return "FullControl"
	}

	if mask&fileReadData != 0 {
		rights = append(rights, "ReadData")
	}
	if mask&fileWriteData != 0 {
		rights = append(rights, "WriteData")
	}
	if mask&fileAppendData != 0 {
		rights = append(rights, "AppendData")
	}
	if mask&fileReadEA != 0 {
		rights = append(rights, "ReadExtendedAttributes")
	}
	if mask&fileWriteEA != 0 {
		rights = append(rights, "WriteExtendedAttributes")
	}
	if mask&fileExecute != 0 {
		rights = append(rights, "Execute")
	}
	if mask&fileDeleteChild != 0 {
		rights = append(rights, "DeleteChild")
	}
	if mask&readControl != 0 {
		rights = append(rights, "ReadControl")
	}
	if mask&writeDAC != 0 {
		rights = append(rights, "WriteDAC")
	}
	if mask&writeOwner != 0 {
		rights = append(rights, "WriteOwner")
	}
	if mask&delete_ != 0 {
		rights = append(rights, "Delete")
	}

	if len(rights) == 0 {
		return fmt.Sprintf("0x%08X", mask)
	}
	return strings.Join(rights, " | ")
}

// scanner holds the shared state for a concurrent scan.
type scanner struct {
	opts     Options
	log      *Logger
	sidCache sync.Map // sidString -> resolved name
	folders  int64    // atomic: folders whose ACL has been read
}

// sidToAccountName resolves a SID to a friendly name, caching the result.
// The same SIDs recur across hundreds of thousands of folders, so caching
// turns millions of (often network-bound) LookupAccount calls into one per SID.
func (s *scanner) sidToAccountName(sid *windows.SID) string {
	key := sid.String()
	if v, ok := s.sidCache.Load(key); ok {
		return v.(string)
	}

	name := key
	if account, domain, _, err := sid.LookupAccount(""); err == nil {
		if domain != "" {
			name = domain + "\\" + account
		} else {
			name = account
		}
	}

	s.sidCache.Store(key, name)
	return name
}

// longPath returns path with the Windows extended-length prefix (\\?\) so that
// Win32 APIs can address paths longer than MAX_PATH (260 chars). This is what
// lets us read ACLs on deeply nested folders that Get-Acl / Get-ChildItem
// report as "does not exist". The original path must be absolute and clean
// (no . or .. segments), which it always is here since we build it by walking
// an absolute root with filepath.Join.
func longPath(path string) string {
	if strings.HasPrefix(path, `\\?\`) {
		return path
	}
	if strings.HasPrefix(path, `\\`) {
		// UNC path: \\server\share -> \\?\UNC\server\share
		return `\\?\UNC\` + path[2:]
	}
	return `\\?\` + path
}

func (s *scanner) getFolderPermissions(path string) ([]PermissionEntry, error) {
	var entries []PermissionEntry

	// NOTE: windows.GetNamedSecurityInfo already frees the Win32 heap copy
	// internally and returns a self-relative descriptor on the Go heap, which
	// is managed by the garbage collector. It must NOT be LocalFree'd — doing
	// so frees Go-owned memory and corrupts the heap (a silent fast-fail crash).
	sd, err := windows.GetNamedSecurityInfo(
		longPath(path),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return nil, fmt.Errorf("GetNamedSecurityInfo failed: %w", err)
	}
	if sd == nil {
		return nil, fmt.Errorf("no security descriptor")
	}

	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return nil, fmt.Errorf("could not get DACL: %w", err)
	}

	aceCount := dacl.AceCount
	for i := uint16(0); i < aceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		err := windows.GetAce(dacl, uint32(i), &ace)
		if err != nil {
			continue
		}

		// Only ACCESS_ALLOWED_ACE and ACCESS_DENIED_ACE place the SID at
		// SidStart. Object/audit/callback ACEs have a different layout (extra
		// GUIDs or flags before the SID), so reading &ace.SidStart on those
		// yields a bogus SID pointer and a native crash when it's dereferenced.
		// Skip anything that isn't a plain allow/deny ACE.
		aceType := ace.Header.AceType
		if aceType != windows.ACCESS_ALLOWED_ACE_TYPE && aceType != windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}

		flags := ace.Header.AceFlags
		isInherited := "False"
		if flags&windows.INHERITED_ACE != 0 {
			isInherited = "True"
		}

		// Skip inherited ACEs early in explicit-only mode, before the
		// (potentially expensive) SID resolution.
		if s.opts.ExplicitOnly && isInherited == "True" {
			continue
		}

		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		// Guard against a malformed SID before any API reads it; an invalid
		// SubAuthorityCount would otherwise over-read memory and crash.
		if !sid.IsValid() {
			continue
		}

		identity := s.sidToAccountName(sid)

		accessType := "Allow"
		if aceType == windows.ACCESS_DENIED_ACE_TYPE {
			accessType = "Deny"
		}

		var inheritFlags []string
		if flags&windows.OBJECT_INHERIT_ACE != 0 {
			inheritFlags = append(inheritFlags, "ObjectInherit")
		}
		if flags&windows.CONTAINER_INHERIT_ACE != 0 {
			inheritFlags = append(inheritFlags, "ContainerInherit")
		}
		if flags&windows.NO_PROPAGATE_INHERIT_ACE != 0 {
			inheritFlags = append(inheritFlags, "NoPropagateInherit")
		}
		if flags&windows.INHERIT_ONLY_ACE != 0 {
			inheritFlags = append(inheritFlags, "InheritOnly")
		}

		inheritStr := "None"
		if len(inheritFlags) > 0 {
			inheritStr = strings.Join(inheritFlags, " | ")
		}

		entries = append(entries, PermissionEntry{
			FolderPath:       path,
			Identity:         identity,
			Rights:           rightsToString(uint32(ace.Mask)),
			AccessType:       accessType,
			IsInherited:      isInherited,
			InheritanceFlags: inheritStr,
		})
	}

	return entries, nil
}

// safeGetFolderPermissions wraps getFolderPermissions so that a Go panic while
// parsing one folder's ACL (e.g. an out-of-range SID sub-authority) is turned
// into an ordinary error and the scan keeps going. Note: this catches Go
// panics only; it cannot catch native access violations from the Win32 layer,
// which is why getFolderPermissions validates ACE types and SIDs up front.
func (s *scanner) safeGetFolderPermissions(path string) (entries []PermissionEntry, err error) {
	defer func() {
		if r := recover(); r != nil {
			entries = nil
			err = fmt.Errorf("panic while reading ACL: %v", r)
		}
	}()
	return s.getFolderPermissions(path)
}

// subdirs lists the immediate child directories of dir using the Win32
// FindFirstFile/FindNextFile APIs directly. This deliberately avoids the
// standard library's os.ReadDir, whose Windows implementation calls
// GetVolumeInformationByHandle and has crashed with a native access violation
// on some toolchains. It also addresses paths via the \\?\ long-path prefix so
// enumeration works past MAX_PATH, and skips reparse points (junctions /
// symlinks) so we don't follow links or loop.
func (s *scanner) subdirs(dir string) ([]string, error) {
	pattern := longPath(dir)
	if !strings.HasSuffix(pattern, `\`) {
		pattern += `\`
	}
	pattern += "*"

	p, err := windows.UTF16PtrFromString(pattern)
	if err != nil {
		return nil, err
	}

	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(p, &fd)
	if err != nil {
		return nil, err
	}
	defer windows.FindClose(h)

	var dirs []string
	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if name != "." && name != ".." {
			isDir := fd.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
			isReparse := fd.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
			if isDir && !isReparse {
				dirs = append(dirs, filepath.Join(dir, name))
			}
		}

		if err := windows.FindNextFile(h, &fd); err != nil {
			if err == windows.ERROR_NO_MORE_FILES {
				break
			}
			return dirs, err
		}
	}
	return dirs, nil
}

// produce walks the directory tree depth-first and feeds folder paths into the
// channel. It does not follow reparse points / symlinks.
func (s *scanner) produce(root string, paths chan<- string) {
	var rec func(path string, depth int)
	rec = func(path string, depth int) {
		paths <- path

		if s.opts.MaxDepth > 0 && depth >= s.opts.MaxDepth {
			return
		}

		s.log.Debug("walk dir: %s", path)
		dirs, err := s.subdirs(path)
		if err != nil {
			// Log, but still recurse into whatever we managed to enumerate.
			s.log.Warn("cannot access %s: %v", path, err)
		}
		for _, sub := range dirs {
			rec(sub, depth+1)
		}
	}
	rec(root, 0)
}

func (s *scanner) reportProgress(done <-chan struct{}) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			s.log.Info("  ...processed %d folders", atomic.LoadInt64(&s.folders))
		}
	}
}

// rotatingCSV streams rows to one or more CSV files. When maxRows > 0 it starts
// a new numbered file once the current one reaches maxRows data rows, so no
// single file exceeds Excel's ~1,048,576-row sheet limit. Each file gets its
// own UTF-8 BOM and header row, so every part opens independently in Excel.
type rotatingCSV struct {
	basePath string
	header   []string
	maxRows  int

	file       *os.File
	w          *csv.Writer
	part       int // number of files opened so far
	rowsInPart int // data rows written to the current file
	files      []string
	closed     bool
}

func newRotatingCSV(basePath string, header []string, maxRows int) (*rotatingCSV, error) {
	rc := &rotatingCSV{basePath: basePath, header: header, maxRows: maxRows}
	if err := rc.openNext(); err != nil {
		return nil, err
	}
	return rc, nil
}

// path returns the filename for the current part. With splitting off, the exact
// basePath is used; otherwise an index is inserted before the extension
// (report.csv -> report_1.csv, report_2.csv, ...).
func (rc *rotatingCSV) path() string {
	if rc.maxRows <= 0 {
		return rc.basePath
	}
	ext := filepath.Ext(rc.basePath)
	return fmt.Sprintf("%s_%d%s", strings.TrimSuffix(rc.basePath, ext), rc.part+1, ext)
}

func (rc *rotatingCSV) openNext() error {
	path := rc.path()
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("could not create output file: %w", err)
	}
	if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		f.Close()
		return fmt.Errorf("could not write output file: %w", err)
	}
	w := csv.NewWriter(f)
	if err := w.Write(rc.header); err != nil {
		f.Close()
		return fmt.Errorf("could not write CSV header: %w", err)
	}
	w.Flush()

	rc.file = f
	rc.w = w
	rc.rowsInPart = 0
	rc.part++
	rc.files = append(rc.files, path)
	return nil
}

func (rc *rotatingCSV) write(row []string) error {
	if rc.maxRows > 0 && rc.rowsInPart >= rc.maxRows {
		rc.w.Flush()
		if err := rc.w.Error(); err != nil {
			return err
		}
		rc.file.Close()
		if err := rc.openNext(); err != nil {
			return err
		}
	}
	if err := rc.w.Write(row); err != nil {
		return err
	}
	rc.rowsInPart++
	return nil
}

func (rc *rotatingCSV) flush() { rc.w.Flush() }

func (rc *rotatingCSV) close() error {
	if rc.closed {
		return nil
	}
	rc.closed = true
	rc.w.Flush()
	err := rc.w.Error()
	if cerr := rc.file.Close(); err == nil {
		err = cerr
	}
	return err
}

// Scan walks rootPath concurrently and streams permission entries to a CSV at
// outputPath. It returns the number of folders scanned and rows written.
func Scan(rootPath, outputPath string, opts Options, logger *Logger) (folders, rows int64, files []string, err error) {
	if logger == nil {
		logger, _ = NewLogger("", Normal, false)
	}

	// Make the root absolute and clean so the \\?\ long-path prefix is valid
	// for every folder we derive from it.
	if abs, aerr := filepath.Abs(rootPath); aerr == nil {
		rootPath = abs
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU() * 4
		if workers < 8 {
			workers = 8
		}
	}

	header := []string{"Folder Path", "Identity", "Rights", "Access Type", "Is Inherited", "Inheritance Flags"}
	out, err := newRotatingCSV(outputPath, header, opts.Split)
	if err != nil {
		return 0, 0, nil, err
	}
	defer out.close()

	s := &scanner{opts: opts, log: logger}

	paths := make(chan string, 1024)
	results := make(chan []PermissionEntry, 1024)

	// Producer: enumerate folders.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.log.Warn("panic while walking directories: %v", r)
			}
			close(paths)
		}()
		s.produce(rootPath, paths)
	}()

	// Workers: read ACLs concurrently.
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				s.log.Debug("read ACL: %s", p)
				entries, err := s.safeGetFolderPermissions(p)
				atomic.AddInt64(&s.folders, 1)
				if err != nil {
					s.log.Warn("could not read ACL for %s: %v", p, err)
					continue
				}
				if len(entries) > 0 {
					results <- entries
				}
			}
		}()
	}

	// Close results once all workers are done.
	go func() {
		wg.Wait()
		close(results)
	}()

	done := make(chan struct{})
	go s.reportProgress(done)

	// Writer: single goroutine (this one) owns the csv.Writer, so writes are
	// serialized without locking. Each folder's rows stay grouped together.
	// Identities on the ignore list are filtered out here, at write time, so
	// the (cheap) ACL reads still run concurrently but never reach the file.
	// ignoreDecisions memoizes the per-identity match result so wildcard
	// patterns are evaluated at most once per distinct identity, not per row.
	var ignored int64
	ignoreActive := opts.Ignore.Len() > 0
	ignoreDecisions := make(map[string]bool)
	for entries := range results {
		for _, e := range entries {
			if ignoreActive {
				skip, known := ignoreDecisions[e.Identity]
				if !known {
					skip = opts.Ignore.Match(e.Identity)
					ignoreDecisions[e.Identity] = skip
				}
				if skip {
					ignored++
					continue
				}
			}
			if err := out.write([]string{
				e.FolderPath,
				e.Identity,
				e.Rights,
				e.AccessType,
				e.IsInherited,
				e.InheritanceFlags,
			}); err != nil {
				close(done)
				return atomic.LoadInt64(&s.folders), rows, out.files, fmt.Errorf("could not write CSV row: %w", err)
			}
			rows++
		}
		// Periodically flush so partial results survive an abrupt exit and to
		// keep the on-disk file roughly current during a long scan.
		if rows%2000 == 0 {
			out.flush()
		}
	}

	close(done)
	if err := out.close(); err != nil {
		return atomic.LoadInt64(&s.folders), rows, out.files, fmt.Errorf("error finalizing CSV: %w", err)
	}

	if ignoreActive {
		logger.Info("Ignored %d entries matching the ignore list", ignored)
	}

	return atomic.LoadInt64(&s.folders), rows, out.files, nil
}
