//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// listenOwnSocket makes the socket at path.
//
// Whoever can write to the socket's folder, or rename a folder above it,
// or turn a link on the way, can put a socket of their own where the
// commands look for serve's. So the path is followed to the folder it
// names, and the folders are looked at, before anything is made. Then a
// lock beside the socket says that this serve is the one there: two that
// start at once do not both take a socket the other has just made for a
// left one.
func listenOwnSocket(path string) (net.Listener, error) {
	dir, err := socketFolder(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil, err
	}
	// A folder serve made stays if it does not come to listen, as the
	// lock in it does: another serve may hold that lock by then.
	return listenIn(dir, filepath.Join(dir, filepath.Base(path)))
}

// listenIn makes the socket at path in dir, a folder with no link on the
// way to it.
func listenIn(dir, path string) (net.Listener, error) {
	if err := ownFolder(dir); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("%s is in use: another serve holds its lock", path)
	}
	l, err := bindSocket(path)
	if err != nil {
		lock.Close()
		return nil, err
	}
	return &lockedListener{l, lock}, nil
}

// socketFolder is the folder that named leads to, for a socket called
// base. Where the folder is not there serve makes it: that one folder,
// for its user and its own group, in a folder that is there and where
// nobody else could move the new one aside. Nothing is made in a place
// that serve would then refuse.
func socketFolder(named, base string) (dir string, err error) {
	long := func(dir string) error {
		if n := len(filepath.Join(dir, base)); n > socketPathMost {
			return fmt.Errorf("the socket's path is %d bytes, and a system takes about %d", n, socketPathMost)
		}
		return nil
	}
	for try := 0; ; try++ {
		if dir, err = ownPath(named); err == nil {
			return dir, long(dir)
		}
		if _, gone := os.Lstat(named); !errors.Is(gone, fs.ErrNotExist) {
			// It is there: a link that leads nowhere, a folder under a
			// file, or one that another serve made this moment.
			if gone == nil && errors.Is(err, fs.ErrNotExist) && try < 3 {
				continue
			}
			return "", err
		}
		above, err := ownPath(filepath.Dir(named))
		if err != nil {
			return "", err
		}
		dir = filepath.Join(above, filepath.Base(named))
		if err := long(dir); err != nil {
			return "", err
		}
		if err := ownAbove(above); err != nil {
			return "", err
		}
		err = os.Mkdir(dir, socketFolderMode)
		if errors.Is(err, fs.ErrExist) && try < 3 {
			continue // another serve made it first: take it as it is
		}
		if err != nil {
			return "", err
		}
		// serve's own group, whatever the folder above hands down: a
		// folder with the set-group bit does, and so does every folder
		// on macOS and the BSDs.
		if err := os.Lchown(dir, -1, os.Getegid()); err != nil {
			syscall.Rmdir(dir)
			return "", err
		}
		return dir, nil
	}
}

// ownPath follows path, which is absolute, to what it names, and takes a
// link on the way only where nobody but serve's user and root could turn
// it elsewhere: the link is theirs, and so is the folder it lies in, up
// to the root. A link of another user's in /tmp would lead the commands
// to a socket of that user's choosing.
func ownPath(path string) (string, error) {
	cur, rest := "/", strings.Split(path, "/")
	for links := 0; len(rest) > 0; {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, name)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > 40 {
			return "", fmt.Errorf("%s: too many links on the way", path)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 && int(st.Uid) != os.Geteuid() {
			return "", fmt.Errorf("the link %s belongs to another user, who could turn it to a folder of their own: name the folder itself", next)
		}
		if err := ownAbove(cur); err != nil {
			return "", fmt.Errorf("the link %s could be changed for another: %w", next, err)
		}
		to, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(to) {
			cur = "/"
		}
		rest = append(strings.Split(to, "/"), rest...)
	}
	return cur, nil
}

// lockedListener gives the lock back when the socket is closed, which
// removes the socket's file.
type lockedListener struct {
	net.Listener
	lock *os.File
}

func (l *lockedListener) Close() error {
	err := l.Listener.Close()
	l.lock.Close()
	return err
}

// ownFolder says whether the socket's folder, and every folder above it,
// is one that only serve's user and root can change: the folder itself
// also by serve's own group, which may connect anyway. A folder above
// that others write to is taken where it is sticky, as /tmp: there they
// cannot rename what is not theirs.
func ownFolder(dir string) error { return ownFolders(dir, true) }

// ownAbove says the same of a folder that something of serve's lies in,
// a folder to make or a link, and of every folder above it.
func ownAbove(dir string) error { return ownFolders(dir, false) }

func ownFolders(dir string, socket bool) error {
	for d := dir; ; d = filepath.Dir(d) {
		fi, err := os.Stat(d)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("who owns %s is not known", d)
		}
		mode, last := fi.Mode(), socket && d == dir
		switch {
		case st.Uid != 0 && int(st.Uid) != os.Geteuid():
			return fmt.Errorf("%s belongs to another user, who could put a socket of their own in place of serve's: use a folder of serve's own", d)
		case last && mode.Perm()&0o002 != 0:
			return fmt.Errorf("every user can write to %s and put a socket of their own there: use a folder of serve's own", d)
		case last && mode.Perm()&0o020 != 0 && int(st.Gid) != os.Getegid():
			return fmt.Errorf("a group that is not serve's can write to %s and put a socket of its own there: use a folder of serve's own", d)
		case !last && mode.Perm()&0o022 != 0 && mode&os.ModeSticky == 0:
			return fmt.Errorf("others can write to %s, above the socket's folder, and put another folder in its place: use a folder of serve's own", d)
		}
		if d == filepath.Dir(d) {
			return nil
		}
	}
}

// umaskMu keeps two sockets from being made at once: the umask is the
// whole process's.
var umaskMu sync.Mutex

// bindSocket makes the socket for its owner alone, gives it serve's group,
// and only then opens it to that group: at no moment can anyone else
// connect, whatever group the folder hands down to its files. serve calls
// it before it starts anything that writes files, since the umask is
// changed for the instant the socket is made.
func bindSocket(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s is there and is no socket", path)
		}
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, fmt.Errorf("%s is in use: something answers there", path)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%s is there, and whether it is in use is not known: %w", path, err)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	umaskMu.Lock()
	old := syscall.Umask(0o177)
	l, err := listen("unix", path)
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		return nil, err
	}
	err = os.Lchown(path, -1, os.Getegid())
	if err == nil {
		err = os.Chmod(path, socketMode)
	}
	if err == nil {
		var fi os.FileInfo
		if fi, err = os.Lstat(path); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); !ok || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != socketMode || int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
				err = fmt.Errorf("%s is not serve's own socket of mode %o: it is %s", path, socketMode, fi.Mode())
			}
		}
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
