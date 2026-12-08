package metrics

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Source fournit les relevés bruts. Proc lit le système ; les tests en fournissent un faux.
type Source interface {
	CPU() (CPUTimes, error)
	Memory() (Memory, error)
	Load() (Load, error)
	Disk(path string) (Disk, error)
}

// Proc lit /proc et statfs. Root vide : « /proc ».
type Proc struct {
	Root string
}

// file lit un fichier de /proc.
func (p Proc) file(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(p.root(), name))
}

// CPU lit les compteurs du processeur (/proc/stat).
func (p Proc) CPU() (CPUTimes, error) {
	b, err := p.file("stat")
	if err != nil {
		return CPUTimes{}, err
	}
	return ParseStat(b)
}

// Memory lit la mémoire totale et disponible (/proc/meminfo).
func (p Proc) Memory() (Memory, error) {
	b, err := p.file("meminfo")
	if err != nil {
		return Memory{}, err
	}
	return ParseMeminfo(b)
}

// Load lit la charge moyenne (/proc/loadavg).
func (p Proc) Load() (Load, error) {
	b, err := p.file("loadavg")
	if err != nil {
		return Load{}, err
	}
	return ParseLoadavg(b)
}

// Disk lit l'occupation du système de fichiers du chemin (statfs).
func (Proc) Disk(path string) (Disk, error) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return Disk{}, fmt.Errorf("statfs %s : %w", path, err)
	}
	return Disk{Blocks: uint64(fs.Blocks), Free: uint64(fs.Bfree)}, nil
}

// ParseStat lit la ligne agrégée « cpu » de /proc/stat. Les noyaux anciens donnent moins
// de colonnes : les absentes valent zéro, mais user, nice, system et idle sont exigées.
func ParseStat(b []byte) (CPUTimes, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || f[0] != "cpu" {
			continue
		}
		if len(f) < 5 {
			return CPUTimes{}, errors.New("/proc/stat : ligne cpu incomplète")
		}
		var v [8]uint64
		for i := 0; i < len(v) && i+1 < len(f); i++ {
			n, err := strconv.ParseUint(f[i+1], 10, 64)
			if err != nil {
				return CPUTimes{}, fmt.Errorf("/proc/stat : colonne %d : %w", i+1, err)
			}
			v[i] = n
		}
		return CPUTimes{User: v[0], Nice: v[1], System: v[2], Idle: v[3], IOWait: v[4], IRQ: v[5], SoftIRQ: v[6], Steal: v[7]}, nil
	}
	return CPUTimes{}, errors.New("/proc/stat : ligne cpu absente")
}

// ParseMeminfo lit MemTotal et MemAvailable (noyau 3.14 et suivants ; toujours présent
// sur Debian 12+ et Ubuntu pris en charge).
func ParseMeminfo(b []byte) (Memory, error) {
	var m Memory
	var total, avail bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		var dst *uint64
		switch f[0] {
		case "MemTotal:":
			dst, total = &m.TotalKiB, true
		case "MemAvailable:":
			dst, avail = &m.AvailableKiB, true
		default:
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return Memory{}, fmt.Errorf("/proc/meminfo : %s : %w", f[0], err)
		}
		*dst = n
	}
	if !total || !avail {
		return Memory{}, errors.New("/proc/meminfo : MemTotal ou MemAvailable absent")
	}
	return m, nil
}

// ParseLoadavg lit les trois premières valeurs de /proc/loadavg.
func ParseLoadavg(b []byte) (Load, error) {
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return Load{}, errors.New("/proc/loadavg : format inattendu")
	}
	var v [3]float64
	for i := range v {
		n, err := strconv.ParseFloat(f[i], 64)
		if err != nil || n < 0 {
			return Load{}, fmt.Errorf("/proc/loadavg : valeur %q invalide", f[i])
		}
		v[i] = n
	}
	return Load{One: v[0], Five: v[1], Fifteen: v[2]}, nil
}
