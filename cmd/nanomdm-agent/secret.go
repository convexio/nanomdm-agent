package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// readSecretInput reads a trimmed secret value from a file path (or stdin when path == "-").
func readSecretInput(path string) (string, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}

// readPassphraseTTY prompts on /dev/tty with terminal echo disabled and returns the entered passphrase.
func readPassphraseTTY(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()

	var oldState syscall.Termios
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		tty.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&oldState)),
	); errno != 0 {
		return nil, fmt.Errorf("tcgets /dev/tty: %w", errno)
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		tty.Fd(),
		uintptr(syscall.TCSETS),
		uintptr(unsafe.Pointer(&newState)),
	); errno != 0 {
		return nil, fmt.Errorf("disable tty echo: %w", errno)
	}
	defer func() {
		_, _, _ = syscall.Syscall(
			syscall.SYS_IOCTL,
			tty.Fd(),
			uintptr(syscall.TCSETS),
			uintptr(unsafe.Pointer(&oldState)),
		)
	}()

	_, _ = fmt.Fprint(tty, prompt)
	line, err := bufio.NewReader(tty).ReadString('\n')
	_, _ = fmt.Fprintln(tty)
	if err != nil && len(line) == 0 {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}
