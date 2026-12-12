package aireview

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// The sandbox Claude Code runs in: Landlock, the kernel's way for a process
// to give up file access for itself and everything it starts
// (https://docs.kernel.org/userspace-api/landlock.html).
//
// Why: the claude process runs as the same user as this service, in the
// same unit, so without it the process could open the other providers'
// keys. And it does open files on a prompt's say-so: Claude Code puts the
// content of a file mentioned as "@/some/path" into the conversation, with
// every tool turned off as well (seen with 2.1.223). claudecode.go turns
// that off in two ways; this is the one that holds whatever Claude Code
// does.
//
// It can read and execute the Nix store (its own program, libraries and the
// certificate bundle), read and write its run's directory, and use four
// devices. Nothing else can be opened: not /run/credentials, not the
// service's state, and of /proc only its own memory map and figures (its
// environment holds the token).
// Landlock also keeps it from tracing a process outside, this service
// included.

// SandboxArg is the first argument with which keisi-hub-review runs itself
// to start Claude Code: "<self> SandboxArg <run directory> <program>
// <args...>".
const SandboxArg = "run-sandboxed"

const (
	sysLandlockCreateRuleset = 444 // the same on amd64 and arm64
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1
	landlockRulePathBeneath      = 1

	prSetNoNewPrivs = 38
	oPath           = 0x200000

	llExecute  = 1 << 0
	llWrite    = 1 << 1
	llReadFile = 1 << 2
	llReadDir  = 1 << 3
	// Rights 4 to 12 (remove, make...) came with ABI 1, 13 (refer) with 2,
	// 14 (truncate) with 3, 15 (ioctl on devices) with 5.
	llABI3 = 1<<15 - 1
	llABI5 = 1<<16 - 1
	// What makes sense on a file that is not a directory.
	llFile = llExecute | llWrite | llReadFile | 1<<14 | 1<<15
)

type landlockRulesetAttr struct {
	accessFS  uint64
	accessNet uint64
	scoped    uint64
}

// landlockPathBeneathAttr is packed in the kernel's header: 12 bytes.
type landlockPathBeneathAttr [12]byte

// RunSandboxed is the main of "keisi-hub-review run-sandboxed": it takes
// the process's file access away and becomes the program. It returns only
// on an error, before anything ran.
func RunSandboxed(args []string) error { return runSandboxed(args) }

// runSandboxed: extra is for the tests, whose program is not in the store.
func runSandboxed(args []string, extra ...fileRule) error {
	if len(args) < 2 {
		return errors.New("usage: " + SandboxArg + " <run directory> <program> [argument...]")
	}
	dir, prog := args[0], args[1]
	if !absClean(dir) || !absClean(prog) {
		return errors.New("the run directory and the program must be absolute, clean paths")
	}
	// Landlock applies to the calling thread; exec then makes this thread
	// the process.
	runtime.LockOSThread()
	if err := restrictFiles(append([]fileRule{
		{path: "/nix/store", access: llExecute | llReadFile | llReadDir, must: true},
		{path: dir, access: llABI5 &^ llExecute, must: true},
		{path: "/dev/null", access: llReadFile | llWrite, must: true},
		{path: "/dev/zero", access: llReadFile},
		{path: "/dev/random", access: llReadFile},
		{path: "/dev/urandom", access: llReadFile, must: true},
		// Claude Code's JavaScript engine finds its stack in the first and
		// its memory use in the second, and fails without.
		{path: "/proc/self/maps", access: llReadFile, must: true, pin: true},
		{path: "/proc/self/stat", access: llReadFile, must: true, pin: true},
	}, extra...)); err != nil {
		return err
	}
	return fmt.Errorf("exec: %w", syscall.Exec(prog, args[1:], os.Environ()))
}

type fileRule struct {
	path   string
	access uint64
	must   bool
	// pin keeps the file's (O_PATH) descriptor open in the program: a rule
	// is about an inode, and procfs makes a new one when it has forgotten
	// the old.
	pin bool
}

// restrictFiles leaves this thread with the given access and no other.
func restrictFiles(rules []fileRule) error {
	abi, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return fmt.Errorf("Landlock is not available: %w", errno)
	}
	if abi < 3 {
		return fmt.Errorf("the kernel's Landlock is too old (ABI %d)", abi)
	}
	handled := uint64(llABI3)
	if abi >= 5 {
		handled = llABI5
	}
	attr, size := landlockRulesetAttr{accessFS: handled}, unsafe.Sizeof(uint64(0))
	if abi >= 6 {
		// No signals to processes outside, and none of their abstract
		// sockets. (An older kernel does not know these fields.)
		attr.scoped, size = 3, unsafe.Sizeof(attr)
	}
	rs, _, errno := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr)), size, 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer syscall.Close(int(rs))
	for _, r := range rules {
		fd, err := syscall.Open(r.path, oPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			if !r.must {
				continue
			}
			return fmt.Errorf("%s: %w", r.path, err)
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			syscall.Close(fd)
			return err
		}
		access := r.access & handled
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			access &= llFile
		}
		var rule landlockPathBeneathAttr
		*(*uint64)(unsafe.Pointer(&rule[0])) = access
		*(*int32)(unsafe.Pointer(&rule[8])) = int32(fd)
		_, _, errno := syscall.Syscall6(sysLandlockAddRule, rs, landlockRulePathBeneath, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		if !r.pin {
			syscall.Close(fd)
		} else if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, 0); errno != 0 {
			return fmt.Errorf("%s: %w", r.path, errno)
		}
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule %s: %w", r.path, errno)
		}
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("no_new_privs: %w", errno)
	}
	if _, _, errno := syscall.Syscall(sysLandlockRestrictSelf, rs, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}
