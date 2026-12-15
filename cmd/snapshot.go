package cmd

import (
	"errors"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/hibouhq/hibou/internal/config"
	"github.com/hibouhq/hibou/internal/publicsnapshot"
	"github.com/hibouhq/hibou/internal/store"
)

func newSnapshotCommand() *cobra.Command {
	group := &cobra.Command{Use: "snapshot", Short: "Transfer signed public datasets between Hibou installations"}
	var inventory, sign, trust, output string
	var approve bool
	var ttl time.Duration
	run := func(c *cobra.Command, args []string) error {
		c.SilenceUsage = true
		if c.Name() == "verify" {
			m, err := publicsnapshot.Load(args[0], trust)
			if err != nil {
				return err
			}
			c.Printf("Verified %s, %d records, %d unresolved, expires %s\n", m.ID, len(m.Datasets.Licenses), len(m.Unresolved), m.Expires.Format(time.RFC3339))
			return nil
		}
		id, err := uuid.Parse(inventory)
		if err != nil || id == uuid.Nil {
			return errors.New("--inventory requires a snapshot UUID")
		}
		if c.Name() == "export" && !approve {
			return errors.New("confirm redistribution of public package identities and texts with --approve-public")
		}
		url := os.Getenv("HIBOU_DATABASE_URL")
		if url == "" {
			return errors.New("set HIBOU_DATABASE_URL for this operator command")
		}
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		db, err := store.New(url)
		if err != nil {
			return err
		}
		defer db.Close()
		ctx := c.Context()
		switch c.Name() {
		case "export":
			key, err := os.ReadFile(sign)
			if err != nil {
				return err
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				return errors.New("--out must be a new file")
			}
			m, err := publicsnapshot.Export(ctx, db, id, ttl, cfg.DepsDev.PrivateNamespaces...)
			if err != nil {
				return err
			}
			data, err := m.Sign(key, time.Now())
			if err != nil {
				return err
			}
			if err := writeFileAtomic(output, data, 0600); err != nil {
				return err
			}
			c.Printf("Exported %s, %d public records, %d unresolved, expires %s\n", m.ID, len(m.Datasets.Licenses), len(m.Unresolved), m.Expires.Format(time.RFC3339))
		case "import":
			count, err := publicsnapshot.Import(ctx, db, id, args[0], trust, cfg.DepsDev.PrivateNamespaces...)
			if err != nil {
				return err
			}
			c.Printf("Activated %d exact bindings for %s\n", count, id)
		case "revoke":
			return publicsnapshot.Revoke(ctx, db, id)
		}
		return nil
	}
	export := &cobra.Command{Use: "export", Short: "Sign approved public archive evidence from an inventory", Args: cobra.NoArgs, RunE: run}
	load := &cobra.Command{Use: "import FILE", Short: "Verify and activate evidence for one inventory", Args: cobra.ExactArgs(1), RunE: run}
	verify := &cobra.Command{Use: "verify FILE", Short: "Verify a signed dataset locally without a database", Args: cobra.ExactArgs(1), RunE: run}
	revoke := &cobra.Command{Use: "revoke", Short: "Remove the active imported dataset from one inventory", Args: cobra.NoArgs, RunE: run}
	for _, c := range []*cobra.Command{export, load, revoke} {
		c.Flags().StringVar(&inventory, "inventory", "", "Target inventory snapshot UUID")
		_ = c.MarkFlagRequired("inventory")
	}
	for _, c := range []*cobra.Command{load, verify} {
		c.Flags().StringVar(&trust, "trust-key", "", "Trusted signer public key (PEM)")
		_ = c.MarkFlagRequired("trust-key")
	}
	export.Flags().StringVar(&sign, "sign-key", "", "Ed25519 PKCS#8 private key (PEM)")
	export.Flags().StringVar(&output, "out", "", "New signed snapshot file")
	export.Flags().BoolVar(&approve, "approve-public", false, "Authorize sharing the matched public identities and archive texts")
	export.Flags().DurationVar(&ttl, "valid-for", 7*24*time.Hour, "Maximum validity, up to 720h")
	for _, flag := range []string{"sign-key", "out"} {
		_ = export.MarkFlagRequired(flag)
	}
	group.AddCommand(export, load, verify, revoke)
	return group
}
