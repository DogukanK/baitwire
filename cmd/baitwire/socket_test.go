//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// socketDir is a folder with a short path: a socket's path has about 100
// bytes, and a test's own folder can be longer than that. Where the
// system's folder for such files is under one that others write to, it is
// in /tmp, where they cannot rename it.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bw")
	if err == nil {
		if real, rerr := filepath.EvalSymlinks(dir); rerr != nil || len(real) > 50 || ownFolder(real) != nil {
			os.RemoveAll(dir)
			dir, err = os.MkdirTemp("/tmp", "bw")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	// On BSD and macOS a new folder takes its parent's group (wheel in
	// /tmp), not the process's: give it serve's, which the folders the
	// tests make in it then take too.
	if err := os.Chown(dir, -1, os.Getegid()); err != nil {
		t.Fatal(err)
	}
	return dir
}

// answerOn serves on l until the function it returns is called. That one
// waits for http.Serve to return: http.Serve closes l as well, and of two
// Closes at once the second returns while the first may still hold the lock.
func answerOn(l net.Listener) (stop func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		http.Serve(l, http.NotFoundHandler())
	}()
	return func() {
		l.Close()
		<-done
	}
}

// serve --admin unix:PATH, end to end: the socket is for serve's user and
// its group whatever the process's umask is, the commands that ask the
// admin listener reach it there, the site's port has none of it, and the
// file is gone when serve stops.
func TestTheAdminListenerOnASocket(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	old := syscall.Umask(0o027) // neither the socket's mode: that is serve's own doing, whatever the process has
	defer syscall.Umask(old)
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	sock := filepath.Join(socketDir(t), "admin.sock")
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"serve", "--listen", addr, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan),
			"--secret-file", write(t, "secret", testSecret), "--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"),
			"--access-log", os.DevNull, "--admin", "unix:" + sock}, io.Discard)
	}()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for i := 0; ; i++ { // serve learns the app before it listens
		if resp, err := c.Get("http://" + addr + "/.env"); err == nil {
			resp.Body.Close()
			break
		} else if i == 600 { // thirty seconds: learning the app takes a while on a busy machine
			t.Fatalf("serve never listened: %v", err)
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	fi, err := os.Lstat(sock)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 {
		t.Fatalf("the socket: %v, %v", fi, err)
	}
	probe := filepath.Join(filepath.Dir(sock), "probe")
	if err := os.WriteFile(probe, nil, 0o666); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(probe); fi.Mode().Perm() != 0o640 {
		t.Errorf("the process's umask was not put back: under 027, a file made with 0666 has %o", fi.Mode().Perm())
	}

	var out strings.Builder
	if err := run([]string{"health", "--admin", "unix:" + sock}, &out); err != nil || !strings.HasPrefix(out.String(), "ok: up ") {
		t.Errorf("health: %v, %q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"clients", "--admin", "unix:" + sock}, &out); err != nil || !strings.Contains(out.String(), "127.0.0.1") || !strings.Contains(out.String(), "suspect") {
		t.Errorf("clients, after this address read a trap: %v, %q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"clients", "--admin", "unix:" + sock, "--release", "127.0.0.1"}, &out); err != nil || !strings.Contains(out.String(), "released 127.0.0.1") {
		t.Errorf("a release: %v, %q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"webhook", "--admin", "unix:" + sock}, &out); err == nil || !strings.Contains(err.Error(), "webhook") {
		t.Errorf("webhook, of a serve that has none: %v, %q", err, out.String())
	}
	// Another local tool, as curl --unix-socket does it.
	raw := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", sock)
	}}}
	res, err := raw.Get("http://localhost/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "baitwire_build_info") {
		t.Errorf("the metrics over the socket: %d\n%s", res.StatusCode, body)
	}
	// The site's own port has no admin listener behind it.
	if res, err := c.Get("http://" + addr + "/clients"); err != nil || res.StatusCode != 404 {
		t.Errorf("/clients at the site's port: %v, %v", res, err)
	}

	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Signal(os.Interrupt); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("the socket after serve stopped: %v", err)
	}
}

// What listenSocket takes and what it refuses of a path, and of what is at
// it: a socket left by a serve that was killed is replaced, and one that
// answers, or anything that is no socket, stays as it is.
func TestTheAdminSocketsPath(t *testing.T) {
	dir := socketDir(t)
	for why, path := range map[string]string{
		"whole path":   "admin.sock",
		"whole path, ": "",
		" bytes":       filepath.Join(dir, strings.Repeat("a", 100)),
		"no such file": filepath.Join(dir, "none", "more", "admin.sock"), // serve makes one folder, not a path of them
	} {
		l, err := listenAdmin("unix:" + path)
		if err == nil {
			l.Close()
		}
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("unix:%s: %v, want %q in it", path, err, why)
		}
	}
	// A path given without unix: is told how to write it.
	if l, err := listenAdmin(filepath.Join(dir, "admin.sock")); err == nil || !strings.Contains(err.Error(), "for a socket write unix:"+dir) {
		t.Errorf("a path alone: %v, %v", l, err)
	}

	// Anything at the path that is no socket stays, whatever it is.
	other, err := net.Listen("unix", filepath.Join(dir, "other.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	things := map[string]func(string) error{
		"a file":             func(p string) error { return os.WriteFile(p, []byte("keep"), 0o600) },
		"a folder":           func(p string) error { return os.Mkdir(p, 0o700) },
		"a pipe":             func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"a link to a socket": func(p string) error { return os.Symlink(filepath.Join(dir, "other.sock"), p) },
	}
	for name, make := range things {
		at := filepath.Join(dir, "thing")
		if err := make(at); err != nil {
			t.Fatal(name, err)
		}
		before, _ := os.Lstat(at)
		if l, err := listenAdmin("unix:" + at); err == nil || !strings.Contains(err.Error(), "is no socket") {
			t.Errorf("%s at the path: %v, %v", name, l, err)
		}
		if after, err := os.Lstat(at); err != nil || after.Mode() != before.Mode() {
			t.Errorf("%s at the path was changed: %v, %v", name, after, err)
		}
		os.Remove(at)
	}
	// A socket that answers is another program's.
	if l, err := listenAdmin("unix:" + filepath.Join(dir, "other.sock")); err == nil || !strings.Contains(err.Error(), "something answers there") {
		t.Errorf("a socket in use: %v, %v", l, err)
	}
	if c, err := net.Dial("unix", filepath.Join(dir, "other.sock")); err != nil {
		t.Errorf("the socket in use was taken: %v", err)
	} else {
		c.Close()
	}

	// One left behind is replaced, and the new one is serve's: made for
	// its owner alone, then opened to its group.
	left := filepath.Join(dir, "admin.sock")
	gone, err := net.Listen("unix", left)
	if err != nil {
		t.Fatal(err)
	}
	gone.(*net.UnixListener).SetUnlinkOnClose(false)
	gone.Close()
	var made os.FileMode
	listen = func(network, addr string) (net.Listener, error) {
		l, err := net.Listen(network, addr)
		if fi, serr := os.Lstat(addr); err == nil && serr == nil {
			made = fi.Mode().Perm()
		}
		return l, err
	}
	old := syscall.Umask(0)
	l, err := listenAdmin("unix:" + left)
	syscall.Umask(old)
	listen = net.Listen
	if err != nil {
		t.Fatalf("over a socket left behind: %v", err)
	}
	if made != 0o600 {
		t.Errorf("the socket was made with mode %o: until its mode is set, others could connect", made)
	}
	fi, err := os.Lstat(left)
	if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 || int(fi.Sys().(*syscall.Stat_t).Gid) != os.Getegid() {
		t.Errorf("the socket: %v, %v", fi, err)
	}
	// While it is held, a second serve does not take it, and it goes on answering.
	stop := answerOn(l)
	if l2, err := listenAdmin("unix:" + left); err == nil || !strings.Contains(err.Error(), "another serve holds its lock") {
		t.Errorf("a second serve at the same path: %v, %v", l2, err)
	}
	if c, err := net.Dial("unix", left); err != nil {
		t.Errorf("the first serve's socket after the second tried: %v", err)
	} else {
		c.Close()
	}
	stop()
	if _, err := os.Lstat(left); !os.IsNotExist(err) {
		t.Errorf("the socket after it was closed: %v", err)
	}
	if l, err = listenAdmin("unix:" + left); err != nil {
		t.Errorf("at the same path after the first closed: %v", err)
	} else {
		l.Close()
	}

	// A socket this user may not open is not known to be free, and stays.
	if os.Getuid() != 0 {
		locked := filepath.Join(dir, "locked.sock")
		held, err := net.Listen("unix", locked)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		if l, err := listenAdmin("unix:" + locked); err == nil || !strings.Contains(err.Error(), "not known") {
			t.Errorf("a socket that cannot be opened: %v, %v", l, err)
		}
		if _, err := os.Lstat(locked); err != nil {
			t.Errorf("it was removed: %v", err)
		}
		// And what a command says to a user outside serve's group, with
		// unix: in any case.
		err = run([]string{"health", "--admin", "UNIX:" + locked}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "no answer from serve's admin listener at UNIX:"+locked+": connect: permission denied: the socket is for serve's user and its group") {
			t.Errorf("health at a socket this user may not open: %v", err)
		}
	}
	err = run([]string{"health", "--admin", "unix:" + filepath.Join(dir, "gone.sock")}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "no answer from serve's admin listener at unix:") || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("health where no socket is: %v", err)
	}
	// An address that refuses is not told about sockets.
	gone, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	if err = run([]string{"health", "--admin", gone.Addr().String()}, io.Discard); err == nil || strings.Contains(err.Error(), "socket is for") {
		t.Errorf("health at an address nothing listens on: %v", err)
	}
}

// The socket's folder, and every folder above it, is one that nobody but
// serve's user, root and, for the folder itself, serve's group can change:
// whoever can could put a socket of their own where the commands look.
func TestTheAdminSocketsFolder(t *testing.T) {
	dir := socketDir(t)
	try := func(path string) error {
		l, err := listenAdmin("unix:" + path)
		if err == nil {
			l.Close()
		}
		return err
	}
	folder := func(mode os.FileMode, parts ...string) string {
		d := filepath.Join(append([]string{dir}, parts...)...)
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	for name, c := range map[string]struct {
		dir  string
		want string
	}{
		"its own":                         {folder(0o700, "own"), ""},
		"its own, its group reads":        {folder(0o750, "read"), ""},
		"its own, its group writes":       {folder(0o770, "group"), ""},
		"every user writes":               {folder(0o777, "open"), "every user can write to"},
		"every user writes, sticky":       {folder(0o777|os.ModeSticky, "sticky"), "every user can write to"},
		"others write":                    {folder(0o702, "others"), "every user can write to"},
		"inside one every user writes to": {folder(0o750, folder(0o777, "wide")[len(dir)+1:], "in"), "above the socket's folder"},
		"inside one a group writes to":    {folder(0o750, folder(0o770, "shared")[len(dir)+1:], "in"), "above the socket's folder"},
		"inside a sticky one, as in /tmp": {folder(0o700, folder(0o777|os.ModeSticky, "tmp")[len(dir)+1:], "in"), ""},
		"two below one every user writes": {folder(0o700, folder(0o777, "far")[len(dir)+1:], "a", "b"), "above the socket's folder"},
	} {
		err := try(filepath.Join(c.dir, "admin.sock"))
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("a folder that is %s: %v", name, err)
		}
	}
	// A link is followed first: what counts is the folder it leads to,
	// and the socket is made there.
	if err := os.Symlink(filepath.Join(dir, "own"), filepath.Join(dir, "to-own")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "open"), filepath.Join(dir, "to-open")); err != nil {
		t.Fatal(err)
	}
	if err := try(filepath.Join(dir, "to-open", "admin.sock")); err == nil || !strings.Contains(err.Error(), "every user can write to "+filepath.Join(dir, "open")) {
		t.Errorf("a link to a folder every user writes to: %v", err)
	}
	l, err := listenAdmin("unix:" + filepath.Join(dir, "to-own", "admin.sock"))
	if err != nil {
		t.Fatalf("a link to a folder of its own: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "own", "admin.sock")); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("the socket behind the link: %v, %v", fi, err)
	}
	l.Close()

	// A folder that hands its group down to what is made in it: the
	// socket is serve's group's all the same. And a group that is not
	// serve's may not write to the folder.
	groups, _ := os.Getgroups()
	other := -1
	for _, g := range groups {
		if g != os.Getegid() {
			other = g
		}
	}
	if other < 0 {
		t.Log("this user is in one group only: a folder of another group was not tried")
		return
	}
	handed := folder(0o750, "handed")
	if err := os.Chown(handed, -1, other); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(handed, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	l, err = listenAdmin("unix:" + filepath.Join(handed, "admin.sock"))
	if err != nil {
		t.Fatalf("a folder that hands down another group: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(handed, "admin.sock")); err != nil || int(fi.Sys().(*syscall.Stat_t).Gid) != os.Getegid() || fi.Mode().Perm() != 0o660 {
		t.Errorf("the socket there: %v, %v", fi, err)
	}
	l.Close()
	if err := os.Chmod(handed, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := try(filepath.Join(handed, "admin.sock")); err == nil || !strings.Contains(err.Error(), "a group that is not serve's can write to") {
		t.Errorf("a folder another group writes to: %v", err)
	}
}

// Many serves that start at once over a socket left behind: one takes it,
// and it is that one's socket that is there afterwards.
func TestOneServeTakesASocketLeftBehind(t *testing.T) {
	dir := socketDir(t)
	path := filepath.Join(dir, "admin.sock")
	for round := range 40 {
		left, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		left.(*net.UnixListener).SetUnlinkOnClose(false)
		left.Close()
		got := make(chan net.Listener, 6)
		start := make(chan bool)
		for range cap(got) {
			go func() {
				<-start
				l, _ := listenAdmin("unix:" + path)
				got <- l
			}()
		}
		close(start)
		var took []net.Listener
		for range cap(got) {
			if l := <-got; l != nil {
				took = append(took, l)
			}
		}
		if len(took) != 1 {
			t.Fatalf("round %d: %d serves took the socket", round, len(took))
		}
		stop := answerOn(took[0])
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("round %d: the one that took it does not answer there: %v", round, err)
		}
		c.Close()
		stop()
	}
}

// A serve that cannot start after its socket was made leaves none behind.
func TestAServeThatDoesNotStartLeavesNoSocket(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	sock := filepath.Join(socketDir(t), "admin.sock")
	err = run([]string{"serve", "--listen", taken.Addr().String(), "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan),
		"--secret-file", write(t, "secret", testSecret), "--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"),
		"--access-log", os.DevNull, "--admin", "unix:" + sock}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("serve on a port that is taken: %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("the socket after serve did not start: %v", err)
	}
}

// A systemd unit that names the address families it allows keeps a socket
// from being made, and the system's own words do not say what to change.
func TestAUnitThatAllowsNoSocketsIsToldSo(t *testing.T) {
	listen = func(network, addr string) (net.Listener, error) {
		return nil, &net.OpError{Op: "listen", Net: network, Err: os.NewSyscallError("socket", syscall.EAFNOSUPPORT)}
	}
	t.Cleanup(func() { listen = net.Listen })
	l, err := listenAdmin("unix:" + filepath.Join(socketDir(t), "admin.sock"))
	if err == nil || !strings.Contains(err.Error(), "address family not supported") || !strings.Contains(err.Error(), "AF_UNIX among them, in RestrictAddressFamilies") {
		t.Errorf("%v, %v", l, err)
	}
	// On an address the words are the system's alone.
	if l, err = listenAdmin("127.0.0.1:0"); err == nil || strings.Contains(err.Error(), "AF_UNIX") {
		t.Errorf("an address: %v, %v", l, err)
	}
}

// Where the socket's folder is not there, serve makes it for its user and
// its group alone, in a folder that is: also in one every user writes to
// where that one is sticky, as /tmp is and the memory volume a pod is
// given. It makes no more than that folder, follows no link that leads
// nowhere, and makes nothing in a place it then refuses.
func TestServeMakesTheSocketsFolder(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	dir := socketDir(t)
	folder := func(mode os.FileMode, name string) string {
		d := filepath.Join(dir, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	gone := func(what, path string) {
		t.Helper()
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %s is there: %v", what, path, err)
		}
	}
	for name, above := range map[string]string{
		"its own folder":         folder(0o700, "own"),
		"a sticky one, as /tmp":  folder(0o777|os.ModeSticky, "tmp"),
		"a pod's memory volume":  folder(0o777|os.ModeSticky|os.ModeSetgid, "volume"),
		"one its group reads in": folder(0o750, "read"),
	} {
		made := filepath.Join(above, "admin")
		l, err := listenAdmin("unix:" + filepath.Join(made, "admin.sock"))
		if err != nil {
			t.Errorf("in %s: %v", name, err)
			continue
		}
		fi, err := os.Lstat(made)
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o750 {
			t.Errorf("in %s: the folder made is %v, %v", name, fi, err)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			t.Errorf("in %s: the folder made is not serve's own", name)
		}
		if si, err := os.Lstat(filepath.Join(made, "admin.sock")); err != nil || si.Mode()&os.ModeSocket == 0 || si.Mode().Perm() != 0o660 {
			t.Errorf("in %s: the socket is %v, %v", name, si, err)
		}
		// A second start finds the folder there, and takes it as it is.
		l.Close()
		if l, err = listenAdmin("unix:" + filepath.Join(made, "admin.sock")); err != nil {
			t.Errorf("in %s, the folder being there: %v", name, err)
			continue
		}
		l.Close()
	}
	// In a folder every user writes to that is not sticky, as the volume
	// on disk a pod is given, a folder of serve's own could be moved
	// aside: refused, and nothing is made there.
	for name, above := range map[string]string{
		"every user writes":            folder(0o777, "open"),
		"every user writes, its group": folder(0o777|os.ModeSetgid, "disk"),
		"a group writes":               folder(0o770, "shared"),
	} {
		made := filepath.Join(above, "admin")
		// Not made and taken away again either: the folder above is as
		// it was, to the time it was last written to.
		before := time.Now().Add(-time.Hour).Truncate(time.Second)
		if err := os.Chtimes(above, before, before); err != nil {
			t.Fatal(err)
		}
		l, err := listenAdmin("unix:" + filepath.Join(made, "admin.sock"))
		if err == nil {
			l.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "above the socket's folder") {
			t.Errorf("in a folder that %s: %v", name, err)
		}
		gone("in a folder that "+name, made)
		if fi, err := os.Stat(above); err != nil || !fi.ModTime().Equal(before) {
			t.Errorf("in a folder that %s: something was made there and taken away: written to at %v, %v", name, fi.ModTime(), err)
		}
	}
	// A path too long is found before anything is made.
	long := filepath.Join(dir, "own", strings.Repeat("b", 60))
	if l, err := listenAdmin("unix:" + filepath.Join(long, strings.Repeat("a", 60))); err == nil || !strings.Contains(err.Error(), " bytes") {
		t.Errorf("a long path: %v, %v", l, err)
	}
	gone("a long path", long)
	// A link that leads nowhere is not a folder to make: what it names is
	// someone else's to say.
	link := filepath.Join(dir, "own", "link")
	if err := os.Symlink(filepath.Join(dir, "own", "elsewhere"), link); err != nil {
		t.Fatal(err)
	}
	if l, err := listenAdmin("unix:" + filepath.Join(link, "admin.sock")); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("through a link that leads nowhere: %v, %v", l, err)
	}
	gone("through a link", filepath.Join(dir, "own", "elsewhere"))
	// A link above the folder to make is followed first: the folder and
	// the socket are where the link leads, by their own names.
	if err := os.Symlink(filepath.Join(dir, "read"), filepath.Join(dir, "own", "to")); err != nil {
		t.Fatal(err)
	}
	if l, err := listenAdmin("unix:" + filepath.Join(dir, "own", "to", "linked", "admin.sock")); err != nil {
		t.Errorf("through a link to a folder: %v", err)
	} else {
		if at := l.Addr().String(); at != filepath.Join(dir, "read", "linked", "admin.sock") {
			t.Errorf("through a link to a folder the socket is at %s", at)
		}
		l.Close()
	}
	// A file where the folder would be is no folder.
	if err := os.WriteFile(filepath.Join(dir, "own", "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err := listenAdmin("unix:" + filepath.Join(dir, "own", "file", "admin.sock")); err == nil {
		l.Close()
		t.Error("a socket under a file")
	}
	// Whatever the process's umask is, nobody else may write to it.
	syscall.Umask(0)
	l, err := listenAdmin("unix:" + filepath.Join(dir, "own", "wide", "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, err := os.Lstat(filepath.Join(dir, "own", "wide")); err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("with no umask the folder made is %v, %v", fi, err)
	}
	syscall.Umask(0o077)
	l2, err := listenAdmin("unix:" + filepath.Join(dir, "own", "narrow", "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if fi, err := os.Lstat(filepath.Join(dir, "own", "narrow")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("under 077 the folder made is %v, %v", fi, err)
	}
}

// The folder serve makes has serve's own group, also where the folder
// above hands its group down, as one with the set-group bit does and
// every folder on macOS and the BSDs: the socket in it is for that group.
func TestTheFolderServeMakesHasItsOwnGroup(t *testing.T) {
	groups, _ := os.Getgroups()
	other := -1
	for _, g := range groups {
		if g != os.Getegid() {
			other = g
		}
	}
	if other < 0 {
		t.Skip("this user has one group")
	}
	above := filepath.Join(socketDir(t), "handed")
	if err := os.Mkdir(above, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(above, -1, other); err != nil {
		t.Skipf("the folder cannot be given the group %d: %v", other, err)
	}
	if err := os.Chmod(above, 0o777|os.ModeSticky|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	l, err := listenAdmin("unix:" + filepath.Join(above, "admin", "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, name := range []string{"admin", "admin/admin.sock"} {
		fi, err := os.Lstat(filepath.Join(above, name))
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Gid) != os.Getegid() || int(st.Uid) != os.Geteuid() {
			t.Errorf("%s belongs to %d:%d, and serve is %d:%d", name, st.Uid, st.Gid, os.Geteuid(), os.Getegid())
		}
	}
}

// A link on the way to the socket is followed only where nobody else could
// turn it: one in a folder that others write to and that is not sticky
// could be changed for a link to a socket of their own, where the commands
// would then ask. The folder it leads to being serve's own does not help.
func TestALinkOnTheWayToTheSocket(t *testing.T) {
	dir := socketDir(t)
	folder := func(mode os.FileMode, name string) string {
		d := filepath.Join(dir, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	own := folder(0o700, "own")
	for name, c := range map[string]struct {
		in   string
		want string
	}{
		"its own folder":                {folder(0o755, "mine"), ""},
		"a sticky one, as /tmp":         {folder(0o777|os.ModeSticky, "tmp"), ""},
		"one every user writes to":      {folder(0o777, "open"), "could be changed for another"},
		"one a group writes to":         {folder(0o770, "shared"), "could be changed for another"},
		"one below such a folder":       {folder(0o700, "open/in"), "could be changed for another"},
		"one below a sticky one":        {folder(0o700, "tmp/in"), ""},
		"one its group only reads from": {folder(0o750, "read"), ""},
	} {
		// To a folder that is there, to one serve makes, and by a
		// relative link with a step up in it.
		for kind, to := range map[string]string{"": own, " (relative)": filepath.Join("..", strings.Repeat("../", strings.Count(c.in[len(dir):], "/")-1), "own")} {
			link := filepath.Join(c.in, "to"+strings.TrimSpace(strings.Trim(kind, " ()")))
			if err := os.Symlink(to, link); err != nil {
				t.Fatal(err)
			}
			for _, sock := range []string{"admin.sock", "made/admin.sock"} {
				l, err := listenAdmin("unix:" + filepath.Join(link, sock))
				if err == nil {
					if at := l.Addr().String(); at != filepath.Join(own, sock) {
						t.Errorf("a link in %s%s: the socket is at %s", name, kind, at)
					}
					l.Close()
				}
				if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
					t.Errorf("a link in %s%s, to %s: %v, want %q", name, kind, sock, err, c.want)
				}
			}
			os.RemoveAll(filepath.Join(own, "made"))
		}
	}
	// The system's own links are root's, in root's folders: /var/run on
	// Linux, /tmp on macOS.
	for _, p := range []string{"/var/run", "/var/lock", "/tmp", "/var"} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		want, err := filepath.EvalSymlinks(p)
		if got, gerr := ownPath(p); err == nil && (gerr != nil || got != want) {
			t.Errorf("%s leads to %s: %q, %v", p, want, got, gerr)
		}
	}
	// Another user's link in a sticky folder is theirs to turn. Only root
	// can make one for the test.
	if os.Geteuid() == 0 {
		theirs := filepath.Join(dir, "tmp", "theirs")
		if err := os.Symlink(own, theirs); err != nil {
			t.Fatal(err)
		}
		if err := os.Lchown(theirs, 65534, -1); err != nil {
			t.Fatal(err)
		}
		if l, err := listenAdmin("unix:" + filepath.Join(theirs, "admin.sock")); err == nil || !strings.Contains(err.Error(), "belongs to another user, who could turn it") {
			t.Errorf("another user's link: %v, %v", l, err)
		}
	}
	// A link that turns in a circle ends.
	if err := os.Symlink(filepath.Join(own, "round"), filepath.Join(own, "round")); err != nil {
		t.Fatal(err)
	}
	if l, err := listenAdmin("unix:" + filepath.Join(own, "round", "admin.sock")); err == nil || !strings.Contains(err.Error(), "too many links") {
		t.Errorf("a link to itself: %v, %v", l, err)
	}
}

// A serve that cannot make its socket in the folder it made leaves the
// folder where a lock is in it: another serve may hold that lock by then.
func TestAFolderWithALockInItStays(t *testing.T) {
	dir := socketDir(t)
	listen = func(string, string) (net.Listener, error) { return nil, errors.New("no socket today") }
	l, err := listenAdmin("unix:" + filepath.Join(dir, "admin", "admin.sock"))
	listen = net.Listen
	if err == nil || !strings.Contains(err.Error(), "no socket today") {
		t.Fatalf("%v, %v", l, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "admin", "admin.sock.lock")); err != nil {
		t.Errorf("the lock is gone with the folder: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "admin", "admin.sock")); err == nil {
		t.Error("a socket is there")
	}
	// The next serve takes the folder and the lock as they are.
	if l, err = listenAdmin("unix:" + filepath.Join(dir, "admin", "admin.sock")); err != nil {
		t.Fatal(err)
	}
	l.Close()
}

// Several serves that start at once where the folder is not there: one
// makes it, one listens, and the others are told that it is taken, not
// that a folder is or is not there.
func TestServesThatStartAtOnceMakeOneFolder(t *testing.T) {
	dir := socketDir(t)
	for round := range 60 {
		path := filepath.Join(dir, "r"+strconv.Itoa(round), "admin.sock")
		type got struct {
			l   net.Listener
			err error
		}
		all := make(chan got, 6)
		start := make(chan bool)
		for range cap(all) {
			go func() {
				<-start
				l, err := listenAdmin("unix:" + path)
				all <- got{l, err}
			}()
		}
		close(start)
		var took []net.Listener
		for range cap(all) {
			g := <-all
			if g.l != nil {
				took = append(took, g.l)
			} else if !strings.Contains(g.err.Error(), "another serve holds its lock") {
				t.Errorf("round %d: one that did not take it says: %v", round, g.err)
			}
		}
		if len(took) != 1 {
			t.Fatalf("round %d: %d serves took the socket", round, len(took))
		}
		if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Fatalf("round %d: the socket of the one that took it: %v, %v", round, fi, err)
		}
		took[0].Close()
	}
}
