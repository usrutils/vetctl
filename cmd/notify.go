// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package cmd

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/usrutils/vetctl/internal/config"
	"github.com/usrutils/vetctl/internal/exitcode"
	"github.com/usrutils/vetctl/internal/notify"
	"github.com/usrutils/vetctl/internal/scanrun"
	"github.com/usrutils/vetctl/internal/ui"
)

func newNotifyCmd(a *app) *cobra.Command {
	c := &cobra.Command{
		Use:   "notify",
		Short: "Test the configured notification channels",
		Long: `Notification channels are configured in [[notify.ntfy]], [[notify.email]],
[[notify.matrix]] and [[notify.pushover]]. "vetctl notify test" sends a
sample message through each of them, so you know delivery works before a
real finding depends on it.`,
		Example: `  vetctl notify test
  vetctl notify test --channel email
  vetctl notify test --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	c.AddCommand(newNotifyTestCmd(a))
	for _, sub := range c.Commands() {
		addDocsFooter(sub)
	}
	return c
}

// notifyResult is one channel in "vetctl notify test --json".
type notifyResult struct {
	Channel    string `json:"channel"`
	Target     string `json:"target"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

func newNotifyTestCmd(a *app) *cobra.Command {
	var kind string
	c := &cobra.Command{
		Use:   "test",
		Short: "Send a sample notification through every configured channel",
		Long: `Send a clearly labeled test message through every configured channel,
regardless of notify.threshold, and report per channel whether it was sent
(and how long it took) or failed (and why). Secrets referenced as env: or
file: are resolved as in a scan, so run it as the user the scan runs as.

Exits 0 when every channel worked, 4 when at least one failed and 5 when no
channel is configured.`,
		Example: `  vetctl notify test                    # all channels
  vetctl notify test --channel email    # only SMTP targets
  vetctl notify test --json | jq '.[] | select(.status == "failed")'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if kind != "" && !slices.Contains(notify.Kinds, kind) {
				return exitcode.New(exitcode.Usage, "USAGE",
					fmt.Sprintf("unknown channel %q (want %s)", kind, strings.Join(notify.Kinds, ", ")),
					"vetctl notify test --help")
			}
			cfg, err := a.config()
			if err != nil {
				return err
			}
			path := orDefault(a.configPath, config.DefaultPath)
			hint := "sudoedit " + path + " (add a [[notify.ntfy]], [[notify.email]], [[notify.matrix]] or [[notify.pushover]] section)"
			if !notify.HasTargets(cfg) {
				return exitcode.New(exitcode.Usage, "NO_CHANNELS", "no notification channel is configured in "+path, hint)
			}
			if notify.Count(cfg, kind) == 0 {
				return exitcode.New(exitcode.Usage, "NO_CHANNELS", "no "+kind+" channel is configured in "+path,
					"sudoedit "+path+" (add a [[notify."+kind+"]] section)")
			}
			if !a.quiet && !a.json {
				fmt.Fprintln(a.stderr, "Sending test notification...")
			}
			host, _ := os.Hostname()
			ds := notify.SendSample(cmd.Context(), cfg, host, kind, scanrun.HTTPClient(cfg))

			failed := 0
			for _, d := range ds {
				if d.Status == notify.StatusFailed {
					failed++
				}
			}
			if a.json {
				out := make([]notifyResult, 0, len(ds))
				for _, d := range ds {
					r := notifyResult{Channel: d.Channel, Target: d.Target, Status: d.Status, DurationMS: d.Duration.Milliseconds()}
					if d.Err != nil {
						r.Error = d.Err.Error()
					}
					out = append(out, r)
				}
				if err := a.writeJSON(out); err != nil {
					return err
				}
			} else {
				s := a.style(a.stdout)
				for _, d := range ds {
					state := s.Green(ui.Pad(d.Status, 6))
					detail := notify.FormatDuration(d.Duration)
					if d.Status == notify.StatusFailed {
						state = s.Red(ui.Pad(d.Status, 6))
						detail += "  " + strings.ReplaceAll(d.Err.Error(), "\n", "; ")
					}
					fmt.Fprintf(a.stdout, "%s %s %s %s\n", ui.Pad(d.Channel, 8), ui.Pad(d.Target, 28), state, detail)
				}
			}
			if failed > 0 {
				noun := "channels"
				if len(ds) == 1 {
					noun = "channel"
				}
				return exitcode.New(exitcode.Runtime, "NOTIFY_FAILED",
					fmt.Sprintf("%d of %d %s failed", failed, len(ds), noun),
					"vetctl config check")
			}
			return nil
		},
	}
	c.Flags().StringVar(&kind, "channel", "", "only test channels of this kind ("+strings.Join(notify.Kinds, ", ")+")")
	_ = c.RegisterFlagCompletionFunc("channel", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return notify.Kinds, cobra.ShellCompDirectiveNoFileComp
	})
	return c
}
