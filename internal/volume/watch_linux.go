//go:build linux

package volume

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// inotify is the Linux Watcher. The descriptor is non-blocking, so the Go
// poller owns it and Close unblocks the reader.
type inotify struct {
	f      *os.File
	events chan Event
	stop   chan struct{} // closed by Close, so a blocked send gives up
	done   chan struct{}
}

// mask: the swap is a rename into the directory; the rest end the watch.
const mask = unix.IN_MOVED_TO | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_UNMOUNT | unix.IN_ONLYDIR

// NewWatcher watches dir, the volume's root as the node sees it, for example
// /proc/<pid>/root/<mountPath>. The path is resolved once: the watch follows
// the directory's inode, not the name.
func NewWatcher(dir string) (Watcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}
	if _, err := unix.InotifyAddWatch(fd, dir, mask); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("inotify watch %s: %w", dir, err)
	}
	w := &inotify{
		f:      os.NewFile(uintptr(fd), "inotify"),
		events: make(chan Event, 16),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go w.read()
	return w, nil
}

func (w *inotify) Events() <-chan Event { return w.events }

func (w *inotify) Close() error {
	close(w.stop)
	err := w.f.Close()
	<-w.done
	return err
}

func (w *inotify) read() {
	defer close(w.done)
	defer close(w.events)
	buf := make([]byte, 64*(unix.SizeofInotifyEvent+unix.NAME_MAX+1))
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				w.send(Event{Kind: Gone, MonoNs: MonoNow()})
			}
			return
		}
		now := MonoNow()
		for _, e := range parse(buf[:n]) {
			e.MonoNs = now
			if !w.send(e) || e.Kind == Gone {
				return
			}
		}
	}
}

func (w *inotify) send(e Event) bool {
	select {
	case w.events <- e:
		return true
	case <-w.stop:
		return false
	}
}

// parse turns one read of an inotify descriptor into events. Only a rename
// of DataLink into the directory is a swap; other entries the kubelet
// creates on the way (..data_tmp, the new ..<timestamp> directory) are not.
func parse(b []byte) []Event {
	var out []Event
	for len(b) >= unix.SizeofInotifyEvent {
		var raw unix.InotifyEvent
		_ = binary.Read(bytes.NewReader(b[:unix.SizeofInotifyEvent]), binary.NativeEndian, &raw)
		end := unix.SizeofInotifyEvent + int(raw.Len)
		if end > len(b) {
			break
		}
		name := string(bytes.TrimRight(b[unix.SizeofInotifyEvent:end], "\x00"))
		b = b[end:]
		switch {
		case raw.Mask&unix.IN_Q_OVERFLOW != 0:
			out = append(out, Event{Kind: Overflow})
		case raw.Mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_UNMOUNT|unix.IN_IGNORED) != 0:
			out = append(out, Event{Kind: Gone})
		case raw.Mask&unix.IN_MOVED_TO != 0 && name == DataLink:
			out = append(out, Event{Kind: Swapped})
		}
	}
	return out
}

// MonoNow reads CLOCK_MONOTONIC in nanoseconds.
func MonoNow() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

// KeyInode returns the inode of dir/key after following ..data, which is
// what an application opening the key's path gets.
func KeyInode(dir, key string) (uint64, error) {
	fi, err := os.Stat(filepath.Join(dir, key))
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("stat %s: no inode", key)
	}
	return st.Ino, nil
}
