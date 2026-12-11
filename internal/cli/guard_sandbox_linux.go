//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// configureSandbox starts the helper inside a user, mount and network namespace. The user
// namespace is mapped to this user, so the helper is root inside and may mount; outside it has
// exactly this user's rights. The network namespace has no route, so the server cannot reach
// anything.
func configureSandbox(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:                    true,
		Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
}

// guardSandboxExec is the helper: it is already in the sandbox namespaces, so it makes the
// project read-only, hides the real home, cleans the environment and execs the server. It never
// returns on success.
func guardSandboxExec(stderr io.Writer) int {
	var spec liveLaunch
	if err := json.Unmarshal([]byte(os.Getenv(sandboxEnv)), &spec); err != nil {
		fmt.Fprintf(stderr, "shipwise guard: sandbox launch: %v\n", err)
		return 125
	}
	if spec.Project == "" || spec.Command == "" {
		fmt.Fprintln(stderr, "shipwise guard: sandbox launch needs a project and a command")
		return 125
	}
	binary, err := exec.LookPath(spec.Command)
	if err != nil {
		fmt.Fprintf(stderr, "shipwise guard: %v\n", err)
		return 125
	}
	fail := func(step string, err error) int {
		fmt.Fprintf(stderr, "shipwise guard: sandbox %s: %v\n", step, err)
		return 125
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fail("make mounts private", err)
	}
	// The project is visible (the server needs its code) but read-only, even to the root of the
	// sandbox user namespace, because a read-only bind mount ignores capabilities.
	if err := unix.Mount(spec.Project, spec.Project, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fail("bind the project", err)
	}
	// A remount replaces the flag set, and the flags inherited from the parent namespace
	// (nosuid, nodev, ...) are locked: clearing them is EPERM. Keep them and add read-only.
	flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY)
	flags |= inheritedMountFlags(spec.Project)
	if err := unix.Mount("", spec.Project, "", flags, ""); err != nil {
		return fail("make the project read-only", err)
	}
	// The real home is replaced by an empty read-only tmpfs unless the project or the server
	// binary lives in it (then the mount would hide what we are about to run).
	if home := spec.RealHome; home != "" && !insideDir(spec.Project, home) && !insideDir(binary, home) {
		if err := unix.Mount("tmpfs", home, "tmpfs", unix.MS_RDONLY, "size=1m,mode=0700"); err != nil {
			return fail("hide the home directory", err)
		}
	}
	if err := unix.Chdir(spec.Project); err != nil {
		return fail("enter the project", err)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + spec.Home,
		"TMPDIR=" + spec.Home,
		"LANG=C.UTF-8",
	}
	argv := append([]string{spec.Command}, spec.Args...)
	if err := unix.Exec(binary, argv, env); err != nil {
		return fail("exec "+spec.Command, err)
	}
	return 0
}

// insideDir reports whether path is dir or below it.
func insideDir(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// inheritedMountFlags returns the per-mount flags of target from /proc/self/mountinfo, so a
// remount can keep them (a locked flag cannot be cleared inside a user namespace).
func inheritedMountFlags(target string) uintptr {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return 0
	}
	var flags uintptr
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || strings.ReplaceAll(fields[4], `\040`, " ") != target {
			continue
		}
		for _, opt := range strings.Split(fields[5], ",") {
			switch opt {
			case "nosuid":
				flags |= unix.MS_NOSUID
			case "nodev":
				flags |= unix.MS_NODEV
			case "noexec":
				flags |= unix.MS_NOEXEC
			case "noatime":
				flags |= unix.MS_NOATIME
			case "nodiratime":
				flags |= unix.MS_NODIRATIME
			case "relatime":
				flags |= unix.MS_RELATIME
			case "sync":
				flags |= unix.MS_SYNCHRONOUS
			}
		}
	}
	return flags
}
