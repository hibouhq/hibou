package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/hibouhq/hibou/internal/lsp"
)

var notifyPushCmd = newNotifyPushCommand()

func newNotifyPushCommand() *cobra.Command {
	var opts lsp.PushOptions
	cmd := &cobra.Command{
		Use: "notify-push", Short: "Ask Hibou to check the forge after a successful push",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts.ExplicitTarget = cmd.Flags().Changed("to")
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
	f.StringVar(&opts.Update.Ref, "ref", "", "Full remote branch or tag ref (defaults to current branch)")
	f.StringVar(&opts.Update.From, "from", "", "Previous commit ID")
	f.StringVar(&opts.Update.To, "to", "", "New commit ID (explicit empty value for deletion)")
	f.BoolVar(&opts.Wait, "wait-remote-ref", false, "Wait up to 30 seconds for the remote-tracking branch to reach --to")
	return cmd
}
