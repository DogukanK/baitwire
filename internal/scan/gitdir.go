package scan

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"slices"
)

// tracked are the files a repository of each stack has at its top, beside
// .gitignore and README.md.
var tracked = map[string][]string{
	"node-express":   {".env.example", "package-lock.json", "package.json"},
	"node-fastify":   {".env.example", "package-lock.json", "package.json"},
	"node-nextjs":    {"next.config.js", "package-lock.json", "package.json"},
	"python-flask":   {".env.example", "requirements.txt"},
	"python-fastapi": {".env.example", "requirements.txt"},
	"python-django":  {".env.example", "manage.py", "requirements.txt"},
	"php-laravel":    {".env.example", "artisan", "composer.json", "composer.lock"},
	"go-http":        {"go.mod", "go.sum"},
	"java-spring":    {"pom.xml"},
	"ruby-rails":     {"Gemfile", "Gemfile.lock", "Rakefile", "config.ru"},
	"dotnet-aspnet":  {"appsettings.json"},
	"generic":        {".env.example"},
}

// gitIndex is the repository's index in base64: version 2 of git's format,
// an entry for each file the clone wrote and the SHA-1 of it all. What
// is drawn in it comes from the commit's name, so it is the same each time.
func (w *proposal) gitIndex() string {
	files := append([]string{".dockerignore", ".gitignore", "Dockerfile", "README.md"}, tracked[w.p.Stack]...)
	slices.Sort(files)
	be := binary.BigEndian
	b := be.AppendUint32([]byte("DIRC"), 2)
	b = be.AppendUint32(b, uint32(len(files)))
	repo := sha1.Sum([]byte(w.d.Commit))
	device, inode := 0x100+uint32(repo[0]), be.Uint32(repo[1:])>>8
	for i, name := range files {
		blob := sha1.Sum([]byte(w.d.Commit + name))
		start := len(b)
		written := be.Uint32(blob[4:]) % 1e9 // nanoseconds
		for range 2 {                        // ctime, then mtime: the clone wrote the file once
			b = be.AppendUint32(b, uint32(w.d.Cloned))
			b = be.AppendUint32(b, written)
		}
		for _, v := range []uint32{device, inode + uint32(i), 0o100644, 0, 0, 200 + be.Uint32(blob[8:])%3000} { // device, inode, mode, owner, group, size
			b = be.AppendUint32(b, v)
		}
		b = append(b, blob[:]...)
		b = be.AppendUint16(b, uint16(len(name)))
		b = append(b, name...)
		b = append(b, bytes.Repeat([]byte{0}, 8-(len(b)-start)%8)...) // one to eight, so that an entry ends on eight bytes
	}
	sum := sha1.Sum(b)
	return base64.StdEncoding.EncodeToString(append(b, sum[:]...))
}
