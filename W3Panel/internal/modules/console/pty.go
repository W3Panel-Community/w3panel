package console

// Terminal (PTY) ouvert par le panneau (todo_console.md §4, lot C2) : le maître reste au
// panneau, l'esclave devient l'entrée et les sorties de « sudo -n w3panel-root module
// console open … ». Sans dépendance de plus : golang.org/x/sys/unix.

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

// openPTY ouvre une paire maître-esclave. L'esclave est ouvert depuis le maître
// (TIOCGPTPEER, Linux 4.13), jamais par son chemin dans /dev/pts. Le maître est non bloquant :
// sa fermeture débloque une lecture en cours.
func openPTY() (master, slave *os.File, err error) {
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	sfd, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TIOCGPTPEER), uintptr(unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC))
	if errno != 0 {
		unix.Close(fd)
		return nil, nil, errno
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		unix.Close(int(sfd))
		return nil, nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/ptmx"), os.NewFile(sfd, "pts"), nil
}

// Bornes de la taille d'un terminal.
const (
	MinCols, MaxCols = 2, 1000
	MinRows, MaxRows = 1, 500
)

// clampSize borne une taille demandée par le navigateur.
func clampSize(cols, rows int) (int, int) {
	return min(max(cols, MinCols), MaxCols), min(max(rows, MinRows), MaxRows)
}

// setSize change la taille du terminal ; le noyau prévient le programme au premier plan
// (SIGWINCH), que sudo relaie.
func setSize(master *os.File, cols, rows int) error {
	cols, rows = clampSize(cols, rows)
	raw, err := master.SyscallConn()
	if err != nil {
		return err
	}
	var ioErr error
	err = raw.Control(func(fd uintptr) {
		ioErr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(rows), Col: uint16(cols)})
	})
	return errors.Join(err, ioErr)
}

// attach branche la commande sur l'esclave : nouvelle session dont l'esclave est le terminal
// de contrôle (Ctrl+C devient SIGINT du programme au premier plan).
func attach(cmd *exec.Cmd, slave *os.File) {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	cmd.SysProcAttr.Setctty = true
	cmd.SysProcAttr.Ctty = 0
}
