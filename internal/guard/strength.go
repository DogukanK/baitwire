package guard

import (
	"bytes"
	"encoding/hex"
	"errors"
	"unicode"
	"unicode/utf8"
)

// weakness says why b would be a poor deployment secret, or is nil. One
// fake secret is enough to try guesses at the deployment secret against,
// with no request to the app, and who has it can make any client's. The
// rule, for the at least 32 bytes that LoadSecret asks for:
//
//   - no pattern that repeats;
//   - text only as hex digits, 8 different ones at least, or as base64;
//   - in base64, and in bytes that are no text, 16 different ones at least;
//   - in base64, neighbours of the same sort (small letters, capitals,
//     digits) in fewer than two places of three. Words run on in one sort;
//     chance does so in one place of three, and reaches two of three once
//     in ten thousand keys of 32 bytes.
//
// It catches what a person types, not every secret that can be guessed.
func weakness(b []byte) error {
	for p := 1; p <= len(b)/2; p++ {
		if bytes.Equal(b[p:], b[:len(b)-p]) {
			return errors.New("it repeats a short pattern")
		}
	}
	text := utf8.Valid(b) && !bytes.ContainsFunc(b, func(r rune) bool { return unicode.IsControl(r) && !unicode.IsSpace(r) })
	if text {
		b = bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("\r"), nil), []byte("\n"), nil) // base64 wraps its lines
	}
	different := map[byte]bool{}
	for _, c := range b {
		different[c] = true
	}
	if text && all(b, func(c byte) bool { _, err := hex.Decode(make([]byte, 1), []byte{'0', c}); return err == nil }) {
		if len(different) < 8 {
			return errors.New("it holds fewer than 8 different hex digits")
		}
		return nil
	}
	if text {
		key := bytes.TrimRight(b, "=")
		if !all(key, func(c byte) bool { return sortOf(c) != 0 || bytes.IndexByte([]byte("+/-_"), c) >= 0 }) {
			return errors.New("it is text that is neither hex nor base64, as a passphrase is")
		}
		same := 0
		for i := 1; i < len(key); i++ {
			if s := sortOf(key[i]); s != 0 && s == sortOf(key[i-1]) {
				same++
			}
		}
		if 3*same >= 2*(len(key)-1) {
			return errors.New("it reads as words, not as a random key")
		}
	}
	if len(different) < 16 {
		return errors.New("it holds fewer than 16 different bytes")
	}
	return nil
}

// sortOf tells small letters, capitals and digits apart; 0 is none of them.
func sortOf(c byte) int {
	switch {
	case c >= 'a' && c <= 'z':
		return 1
	case c >= 'A' && c <= 'Z':
		return 2
	case c >= '0' && c <= '9':
		return 3
	}
	return 0
}

func all(b []byte, ok func(byte) bool) bool {
	for _, c := range b {
		if !ok(c) {
			return false
		}
	}
	return true
}
