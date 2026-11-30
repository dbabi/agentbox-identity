// Package ids mints and checks agentbox task ids: "task_" and a ULID (26 Crockford base32 digits, a 48-bit
// millisecond time then 80 random bits). Copied from agentbox's internal/ids/ids.go (Apache-2.0, same owner), cut down
// to the task kind, so a task id from agentbox's rootd is used here as is.
package ids

import (
	"crypto/rand"
	"regexp"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// The first digit can only be 0-7, since 26*5 = 130 bits hold 128.
var re = regexp.MustCompile(`^task_[0-7][0-9A-HJKMNP-TV-Z]{25}$`)

// NewTask returns a fresh task id.
func NewTask() string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	for i := 0; i < 6; i++ {
		b[i] = byte(ms >> (40 - 8*i))
	}
	_, _ = rand.Read(b[6:]) // never fails (crypto/rand, Go 1.24+)
	hi, lo := uint64(0), uint64(0)
	for i := 0; i < 8; i++ {
		hi, lo = hi<<8|uint64(b[i]), lo<<8|uint64(b[8+i])
	}
	var d [26]byte
	for i := 25; i >= 0; i-- {
		d[i] = crockford[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}
	return "task_" + string(d[:])
}

// ValidTask reports whether s is a well-formed task id.
func ValidTask(s string) bool { return re.MatchString(s) }
