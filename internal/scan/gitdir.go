package scan

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
)

// tracked are the files a repository of each stack has at its top, beside
// .gitignore and README.md: what the index lists where there is no source to
// list files from.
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
// The hash of a file is made up: the real one would tell who guesses the
// file's content that the guess is right.
func (w *proposal) gitIndex() string {
	files := w.indexed()
	be := binary.BigEndian
	b := be.AppendUint32([]byte("DIRC"), 2)
	b = be.AppendUint32(b, uint32(len(files)))
	repo := sha1.Sum([]byte(w.d.Commit))
	device, inode := 0x100+uint32(repo[0]), be.Uint32(repo[1:])>>8
	written := be.Uint32(repo[5:]) % 5e8 // nanoseconds: the clone writes one file after another, all in a second
	for i, f := range files {
		blob := sha1.Sum([]byte(w.d.Commit + f.path))
		start := len(b)
		written += 40_000 + be.Uint32(blob[4:])%200_000
		for range 2 { // ctime, then mtime: the clone wrote the file once
			b = be.AppendUint32(b, uint32(w.d.Cloned))
			b = be.AppendUint32(b, written)
		}
		for _, v := range []uint32{device, inode + uint32(i), f.mode, 0, 0, f.size} { // device, inode, mode, owner, group, size
			b = be.AppendUint32(b, v)
		}
		b = append(b, blob[:]...)
		b = be.AppendUint16(b, uint16(len(f.path)))
		b = append(b, f.path...)
		b = append(b, bytes.Repeat([]byte{0}, 8-(len(b)-start)%8)...) // one to eight, so that an entry ends on eight bytes
	}
	sum := sha1.Sum(b)
	return base64.StdEncoding.EncodeToString(append(b, sum[:]...))
}
