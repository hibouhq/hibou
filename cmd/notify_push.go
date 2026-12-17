package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"

	"github.com/spf13/cobra"

	"github.com/hibouhq/hibou/internal/lsp"
	"github.com/hibouhq/hibou/internal/pushhint"
)

var notifyPushCmd = newNotifyPushCommand()

func newNotifyPushCommand() *cobra.Command {
	var (
		opts        lsp.PushOptions
		fromStdin   bool
		detach      bool
		updatesJSON string
	)
	cmd := &cobra.Command{
		Use: "notify-push", Short: "Ask Hibou to check the forge after a successful push",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.ExplicitTarget = cmd.Flags().Changed("to")
			if updatesJSON != "" {
				var parsed []pushhint.Update
				if err := json.Unmarshal([]byte(updatesJSON), &parsed); err != nil {
					return fmt.Errorf("invalid --updates-json: %w", err)
				}
				opts.Updates = parsed
			} else if fromStdin {
				parsed, err := lsp.ParsePrePushUpdates(cmd.InOrStdin())
				if err != nil {
					return err
				}
				if len(parsed) == 0 {
					return nil
				}
				opts.Updates = parsed
			}
			if detach {
				return spawnDetachedNotifyPush(opts)
			}
			result, err := lsp.NotifyPush(cmd.Context(), opts)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Push hint accepted (mode=%s, woken=%t)\n", result.DeliveryMode, result.Woken)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Remote, "remote", "origin", "Git remote that received the push")
	f.StringVar(&opts.Source, "source", "cli", "Hint source (cli or hook)")
	f.StringVar(&opts.Update.Ref, "ref", "", "Full remote branch or tag ref (defaults to current branch)")
	f.StringVar(&opts.Update.From, "from", "", "Previous commit ID")
	f.StringVar(&opts.Update.To, "to", "", "New commit ID (explicit empty value for deletion)")
	f.BoolVar(&opts.Wait, "wait-remote-ref", false, "Wait up to 30 seconds for the remote-tracking branch to reach --to")
	f.BoolVar(&fromStdin, "stdin", false, "Read Git pre-push ref updates from stdin")
	f.BoolVar(&detach, "detach", false, "Send the push hint in a detached background process and exit immediately")
	f.StringVar(&updatesJSON, "updates-json", "", "")
	_ = f.MarkHidden("updates-json")
	return cmd
}

func spawnDetachedNotifyPush(opts lsp.PushOptions) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"notify-push", "--remote", opts.Remote}
	if opts.Source != "" {
		args = append(args, "--source", opts.Source)
	}
	if len(opts.Updates) > 0 {
		encoded, err := json.Marshal(opts.Updates)
		if err != nil {
			return err
		}
		args = append(args, "--updates-json", string(encoded))
	} else {
		if opts.Update.Ref != "" {
			args = append(args, "--ref", opts.Update.Ref)
		}
		if opts.Update.From != "" {
			args = append(args, "--from", opts.Update.From)
		}
		if opts.ExplicitTarget || opts.Update.To != "" {
			args = append(args, "--to="+opts.Update.To)
		}
		if opts.Wait {
			args = append(args, "--wait-remote-ref")
		}
	}
	c := exec.Command(exe, args...) // #nosec G204 -- re-execs the current hibou binary with validated CLI flags.
	c.SysProcAttr = detachedSysProcAttr()
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err == nil {
		c.Stdin = devNull
		c.Stdout = devNull
		c.Stderr = devNull
		defer devNull.Close()
	}
	return c.Start()
}
