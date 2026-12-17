package lsp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/hibouhq/hibou/internal/cliclient"
	"github.com/hibouhq/hibou/internal/pushhint"
)

type PushOptions struct {
	Remote         string
	Update         pushhint.Update
	Updates        []pushhint.Update
	Source         string
	ExplicitTarget bool
	Wait           bool
}

// ParsePrePushUpdates reads standard Git pre-push hook stdin lines
// (`<local-ref> <local-oid> <remote-ref> <remote-oid>`) into bounded updates.
func ParsePrePushUpdates(r io.Reader) ([]pushhint.Update, error) {
	scanner := bufio.NewScanner(r)
	var updates []pushhint.Update
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return nil, errors.New("expected 4 fields per pre-push line")
		}
		to := fields[1]
		if strings.Trim(to, "0") == "" {
			to = ""
		}
		from := fields[3]
		if strings.Trim(from, "0") == "" {
			from = ""
		}
		u := pushhint.Update{Ref: fields[2], From: from, To: to}
		if !u.Valid() {
			continue
		}
		updates = append(updates, u)
		if len(updates) >= 8 {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return updates, nil
}

// Refuse ambiguous destinations, including a separate push URL pointing
// to a fork. A tracking branch alone does not identify a repository.
func (g git) pushRemote(ctx context.Context, name string) (remote, error) {
	var dest remote
	if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, "/\r\n") {
		return dest, errors.New("invalid remote name")
	}
	for _, args := range [][]string{{"remote", "get-url", "--all", name}, {"remote", "get-url", "--push", "--all", name}} {
		raw, err := g.output(ctx, args...)
		if err != nil || strings.ContainsAny(raw, "\r\n") {
			return remote{}, errors.New("expected a single Git remote URL")
		}
		parsed, err := parseRemote(raw)
		if err != nil || dest.Host != "" && parsed != dest {
			return remote{}, errors.New("expected matching forge fetch and push URLs")
		}
		dest = parsed
	}
	return dest, nil
}

func (c *apiClient) sendHint(ctx context.Context, info apiRepo, dest remote, req pushhint.Request) (pushhint.Response, error) {
	var result pushhint.Response
	bound, err := parseRemote(info.HTMLURL)
	id, idErr := uuid.Parse(info.ID)
	if err != nil || idErr != nil || bound != dest || c.token == "" {
		return result, errors.New("push destination does not match the Hibou repository")
	}
	if err := cliclient.CheckServerURL(c.server, false); err != nil {
		return result, err
	}
	err = c.do(ctx, http.MethodPost, "/repos/"+id.String()+"/push-hints", nil, req, &result, nil)
	return result, err
}

// NotifyPush shares repository resolution and transport with the LSP. It
// never fetches or substitutes an unpushed local HEAD for the tracking ref.
func NotifyPush(ctx context.Context, o PushOptions) (pushhint.Response, error) {
	var zero pushhint.Response
	login, err := cliclient.New()
	if err != nil {
		return zero, err
	}
	if err := cliclient.CheckServerURL(login.Server, false); err != nil {
		return zero, err
	}
	client := apiClient{server: login.Server, token: login.Token, http: login.HTTPClient, agent: "hibou-notify-push"}
	source := strings.ToLower(strings.TrimSpace(o.Source))
	if source == "" {
		source = "cli"
	}
	switch source {
	case "cli", "hook":
	default:
		return zero, errors.New("invalid push hint source (expected cli or hook)")
	}
	dir, err := os.Getwd()
	if err != nil {
		return zero, err
	}
	g := git{root: dir}
	dest, err := g.pushRemote(ctx, o.Remote)
	if err != nil {
		return zero, err
	}
	updates := append([]pushhint.Update(nil), o.Updates...)
	if len(updates) > 0 {
		if len(updates) > 8 {
			updates = updates[:8]
		}
		for _, item := range updates {
			if !item.Valid() {
				return zero, errors.New("invalid ref or commit ID")
			}
		}
		if o.Wait {
			wait, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			for _, item := range updates {
				if !strings.HasPrefix(item.Ref, "refs/heads/") || strings.Trim(item.To, "0") == "" {
					continue
				}
				tracking := "refs/remotes/" + o.Remote + "/" + strings.TrimPrefix(item.Ref, "refs/heads/")
				for {
					sha, e := g.output(wait, "rev-parse", "--verify", "--end-of-options", tracking)
					if e == nil && strings.EqualFold(strings.TrimSpace(sha), item.To) {
						break
					}
					select {
					case <-wait.Done():
						return zero, wait.Err()
					case <-time.After(300 * time.Millisecond):
					}
				}
			}
		}
	} else {
		u := o.Update
		if u.Ref == "" {
			branch := g.branch(ctx)
			u.Ref = "refs/heads/" + branch
			if upstream, e := g.output(ctx, "for-each-ref", "--format=%(upstream:remotename)%09%(upstream:remoteref)", "refs/heads/"+branch); e == nil {
				if name, ref, ok := strings.Cut(upstream, "\t"); ok && name == o.Remote {
					u.Ref = ref
				}
			}
		}
		if !u.Valid() {
			return zero, errors.New("invalid ref or commit ID")
		}
		if !o.ExplicitTarget || o.Wait {
			if !strings.HasPrefix(u.Ref, "refs/heads/") || o.Wait && (!o.ExplicitTarget || strings.Trim(u.To, "0") == "") {
				return zero, errors.New("specify --to for tags and a nonzero branch target for --wait-remote-ref")
			}
			tracking := "refs/remotes/" + o.Remote + "/" + strings.TrimPrefix(u.Ref, "refs/heads/")
			wait, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			for {
				sha, e := g.output(wait, "rev-parse", "--verify", "--end-of-options", tracking)
				if e == nil && (!o.Wait || u.To == sha) {
					u.To = sha
					break
				}
				if !o.Wait {
					return zero, errors.New("missing remote-tracking branch, specify --ref and --to")
				}
				select {
				case <-wait.Done():
					return zero, wait.Err()
				case <-time.After(300 * time.Millisecond):
				}
			}
		}
		if !u.Valid() {
			return zero, errors.New("invalid remote-tracking commit")
		}
		updates = []pushhint.Update{u}
	}
	for _, ref := range remoteCandidates(dest, "") {
		info, e := client.repo(ctx, ref)
		if e != nil {
			if isStatus(e, 403) || isStatus(e, 404) {
				continue
			}
			return zero, e
		}
		if bound, e := parseRemote(info.HTMLURL); e == nil && bound == dest {
			return client.sendHint(ctx, info, dest, pushhint.Request{Source: source, Updates: updates})
		}
	}
	return zero, errors.New("no matching accessible Hibou repository for this remote")
}
