//go:build linux || darwin || freebsd

package main

// The terminal modes an SSH client sends with its request for a terminal
// (RFC 4254, section 8), put on the terminal before the session's process
// starts: a client that asked for no echo gets none.

import (
	"encoding/binary"
	"os"

	"golang.org/x/sys/unix"
)

func sshFlag[T ~uint32 | ~uint64](f *T, bit T, on bool) {
	if on {
		*f |= bit
	} else {
		*f &^= bit
	}
}

// sshApplyModes reads the opcodes this helper knows and leaves the rest as
// the system made the terminal. What cannot be read or set changes nothing.
func sshApplyModes(tty *os.File, modes string) {
	if modes == "" {
		return
	}
	fd := int(tty.Fd())
	t, err := unix.IoctlGetTermios(fd, sshTermGet)
	if err != nil {
		return
	}
	char := func(i int, v uint32) {
		if v == 255 {
			t.Cc[i] = sshVDisable
		} else if v < 255 {
			t.Cc[i] = uint8(v)
		}
	}
	for b := []byte(modes); len(b) >= 5; b = b[5:] {
		op, v := b[0], binary.BigEndian.Uint32(b[1:5])
		// 0 ends the list; from 160 on an opcode's argument has no set size.
		if op == 0 || op >= 160 {
			break
		}
		on := v != 0
		switch op {
		case 1:
			char(unix.VINTR, v)
		case 2:
			char(unix.VQUIT, v)
		case 3:
			char(unix.VERASE, v)
		case 4:
			char(unix.VKILL, v)
		case 5:
			char(unix.VEOF, v)
		case 6:
			char(unix.VEOL, v)
		case 8:
			char(unix.VSTART, v)
		case 9:
			char(unix.VSTOP, v)
		case 10:
			char(unix.VSUSP, v)
		case 34:
			sshFlag(&t.Iflag, unix.INLCR, on)
		case 35:
			sshFlag(&t.Iflag, unix.IGNCR, on)
		case 36:
			sshFlag(&t.Iflag, unix.ICRNL, on)
		case 38:
			sshFlag(&t.Iflag, unix.IXON, on)
		case 39:
			sshFlag(&t.Iflag, unix.IXANY, on)
		case 40:
			sshFlag(&t.Iflag, unix.IXOFF, on)
		case 41:
			sshFlag(&t.Iflag, unix.IMAXBEL, on)
		case 50:
			sshFlag(&t.Lflag, unix.ISIG, on)
		case 51:
			sshFlag(&t.Lflag, unix.ICANON, on)
		case 53:
			sshFlag(&t.Lflag, unix.ECHO, on)
		case 54:
			sshFlag(&t.Lflag, unix.ECHOE, on)
		case 55:
			sshFlag(&t.Lflag, unix.ECHOK, on)
		case 56:
			sshFlag(&t.Lflag, unix.ECHONL, on)
		case 57:
			sshFlag(&t.Lflag, unix.NOFLSH, on)
		case 58:
			sshFlag(&t.Lflag, unix.TOSTOP, on)
		case 59:
			sshFlag(&t.Lflag, unix.IEXTEN, on)
		case 60:
			sshFlag(&t.Lflag, unix.ECHOCTL, on)
		case 61:
			sshFlag(&t.Lflag, unix.ECHOKE, on)
		case 70:
			sshFlag(&t.Oflag, unix.OPOST, on)
		case 72:
			sshFlag(&t.Oflag, unix.ONLCR, on)
		case 73:
			sshFlag(&t.Oflag, unix.OCRNL, on)
		}
	}
	unix.IoctlSetTermios(fd, sshTermSet, t)
}
