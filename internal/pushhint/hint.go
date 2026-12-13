// Package pushhint defines the bounded notification shared by connected
// clients and the forge poller. A notification is never a forge observation.
package pushhint

import (
	"regexp"
	"strings"
)

type Request struct {
	Source  string   `json:"source"`
	Updates []Update `json:"updates"`
}

type Update struct {
	Ref  string `json:"ref"`
	From string `json:"from_commit,omitempty"`
	To   string `json:"to_commit"`
}

type Response struct {
	DeliveryMode    string `json:"delivery_mode"`
	Woken           bool   `json:"woken"`
	CooldownSeconds int    `json:"cooldown_seconds"`
	Fouine          int    `json:"queued_fouine_scans"`
	Dependencies    int    `json:"queued_dep_extractions"`
	Secrets         int    `json:"queued_secret_scans"`
}

var (
	refName = regexp.MustCompile(`^refs/(heads|tags)/[A-Za-z0-9._/-]+$`)
	commit  = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

func (u Update) Valid() bool {
	if !refName.MatchString(u.Ref) || strings.Contains(u.Ref, "..") || strings.HasSuffix(u.Ref, ".") {
		return false
	}
	for _, part := range strings.Split(u.Ref, "/")[2:] {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasPrefix(part, "-") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return (u.From == "" || commit.MatchString(u.From)) && (u.To == "" || commit.MatchString(u.To))
}
