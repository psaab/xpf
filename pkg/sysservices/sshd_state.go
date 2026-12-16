package sysservices

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/diagcmd"
)

// SSHDState is the observed operational state of the host ssh service.
type SSHDState uint8

const (
	// SSHDUnknown means the state could not be established.
	SSHDUnknown SSHDState = iota
	// SSHDRunning means systemd reports the sshd service active.
	SSHDRunning
	// SSHDStopped means neither the sshd service nor its activation socket serves.
	SSHDStopped
	// SSHDRunningSocketActivated means ssh.socket is listening and can activate
	// the loaded, inactive sshd service on demand.
	SSHDRunningSocketActivated
)

func (s SSHDState) String() string {
	switch s {
	case SSHDRunning:
		return "running"
	case SSHDRunningSocketActivated:
		return "running (socket-activated)"
	case SSHDStopped:
		return "stopped"
	default:
		return "unknown"
	}
}

const (
	// SSHDPrimaryUnit is the systemd service unit queried first for host SSH.
	SSHDPrimaryUnit = "sshd.service"
	// SSHDFallbackUnit is the canonical Debian/Ubuntu unit name queried when
	// SSHDPrimaryUnit reports LoadState=not-found (#19335, #20472).
	SSHDFallbackUnit = "ssh.service"
	// SSHDSocketUnit is the socket-activation unit queried when the resolved
	// SSH service unit is inactive.
	SSHDSocketUnit = "ssh.socket"
)

// SystemdUnitStatus holds the LoadState, ActiveState, and SubState reported by
// systemd for a unit.
type SystemdUnitStatus struct {
	Load   string
	Active string
	Sub    string
}

// ResolveSSHDServiceUnit probes SSHDPrimaryUnit and, when systemd reports
// LoadState=not-found (socket-activated Debian/Ubuntu hosts without the
// sshd.service alias symlink, #19335/#20472), falls back to SSHDFallbackUnit.
// Both the daemon reload path and the operational display probe share this
// resolution policy.
func ResolveSSHDServiceUnit(
	probe func(unit string) (SystemdUnitStatus, string, bool, error),
) (unit string, status SystemdUnitStatus, raw string, ok bool, err error) {
	unit = SSHDPrimaryUnit
	status, raw, ok, err = probe(unit)
	if err != nil {
		return unit, status, raw, false, err
	}
	if ok && status.Load == "not-found" {
		fbStatus, fbRaw, fbOK, fbErr := probe(SSHDFallbackUnit)
		if fbErr != nil {
			return SSHDFallbackUnit, fbStatus, fbRaw, false, fbErr
		}
		if !fbOK {
			return SSHDFallbackUnit, fbStatus, fbRaw, false, nil
		}
		if fbStatus.Load != "not-found" {
			return SSHDFallbackUnit, fbStatus, fbRaw, true, nil
		}
	}
	return unit, status, raw, ok, nil
}

// ProbeSSHDState observes sshd.service (falling back to ssh.service when
// sshd.service is not-found, #19335/#20472) and, when it is inactive,
// ssh.socket. An active service is running; a loaded inactive service with a
// listening socket is socket-activated; a confirmed inactive/absent socket is
// stopped. It shares the diagnostic process budget and reports unknown when
// canceled, over budget, or systemd cannot establish a trustworthy state.
func ProbeSSHDState(ctx context.Context) SSHDState {
	if ctx == nil || ctx.Err() != nil {
		return SSHDUnknown
	}
	release, err := diagcmd.DefaultLimiter.Acquire()
	if err != nil {
		return SSHDUnknown
	}
	defer release()

	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	_, service, serviceOut, ok, err := ResolveSSHDServiceUnit(func(unit string) (SystemdUnitStatus, string, bool, error) {
		out, probeErr := systemdUnitState(probeCtx, unit)
		if probeErr != nil {
			return SystemdUnitStatus{}, "", false, probeErr
		}
		st, parsed := parseSystemdUnitState(out)
		return st, out, parsed, nil
	})
	if err != nil || !ok {
		return SSHDUnknown
	}
	if service.isRunning() {
		return SSHDRunning
	}
	if !service.isStopped() {
		return SSHDUnknown
	}

	socketOut, err := systemdUnitState(probeCtx, SSHDSocketUnit)
	if err != nil {
		return SSHDUnknown
	}
	return parseSSHDUnitStates(serviceOut, socketOut)
}

func systemdUnitState(ctx context.Context, unit string) (string, error) {
	cmd := exec.CommandContext(ctx, "systemctl", "show", unit,
		"--property=LoadState", "--property=ActiveState", "--property=SubState", "--value")
	// Killing systemctl does not close stdout inherited by its children.
	// Cap Output's pipe-drain wait as well as the command deadline.
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func parseSystemdUnitState(out string) (SystemdUnitStatus, bool) {
	fields := strings.Fields(out)
	if len(fields) != 3 {
		return SystemdUnitStatus{}, false
	}
	return SystemdUnitStatus{Load: fields[0], Active: fields[1], Sub: fields[2]}, true
}

func (u SystemdUnitStatus) isRunning() bool {
	return u.Load == "loaded" && u.Active == "active"
}

func (u SystemdUnitStatus) isStopped() bool {
	return (u.Load == "loaded" || u.Load == "masked") &&
		(u.Active == "inactive" || u.Active == "failed")
}

func (u SystemdUnitStatus) isListening() bool {
	return u.Load == "loaded" && u.Active == "active" && u.Sub == "listening"
}

func (u SystemdUnitStatus) isStoppedOrAbsent() bool {
	if u.isStopped() {
		return true
	}
	return u.Load == "not-found" && u.Active == "inactive"
}

func parseSSHDUnitStates(serviceOut, socketOut string) SSHDState {
	service, ok := parseSystemdUnitState(serviceOut)
	if !ok {
		return SSHDUnknown
	}
	if service.isRunning() {
		return SSHDRunning
	}
	if !service.isStopped() {
		return SSHDUnknown
	}
	socket, ok := parseSystemdUnitState(socketOut)
	if !ok {
		return SSHDUnknown
	}
	if service.Load == "loaded" && service.Active == "inactive" && socket.isListening() {
		return SSHDRunningSocketActivated
	}
	if socket.isStoppedOrAbsent() {
		return SSHDStopped
	}
	return SSHDUnknown
}

// UnmanagedSSHLine formats the shared show-system-services SSH row when the
// service is not managed by xpf configuration.
func UnmanagedSSHLine(state SSHDState) string {
	line := "  SSH:            " + state.String() + " (not managed — no system services ssh"
	switch state {
	case SSHDRunning:
		line += "; sshd serves under base-image defaults"
	case SSHDRunningSocketActivated:
		line += "; ssh.socket listens under base-image defaults"
	}
	return line + ")"
}
