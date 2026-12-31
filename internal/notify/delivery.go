// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/usrutils/vetctl/internal/config"
	"github.com/usrutils/vetctl/internal/finding"
	"github.com/usrutils/vetctl/internal/report"
)

// Kinds lists the channel kinds in the order they are tried.
var Kinds = []string{"ntfy", "email", "matrix", "pushover"}

// Delivery statuses.
const (
	StatusSent    = "sent"
	StatusSkipped = "skipped"
	StatusFailed  = "failed"
)

// Delivery is what happened with one configured channel.
type Delivery struct {
	Channel  string // ntfy, email, matrix, pushover
	Target   string // e.g. smtp.example.com:587 or ntfy.sh/alerts
	Status   string // sent, skipped or failed
	Duration time.Duration
	Err      error
}

// channel is one configured target with its send function.
type channel struct {
	kind   string
	target string
	send   func(ctx context.Context, m Message) error
}

// channels returns every configured target, filtered by kind when kind is
// not empty.
func channels(cfg *config.Config, client *http.Client, kind string) []channel {
	if client == nil {
		client = http.DefaultClient
	}
	var out []channel
	add := func(c channel) {
		if kind == "" || kind == c.kind {
			out = append(out, c)
		}
	}
	for _, t := range cfg.Notify.Ntfy {
		add(channel{"ntfy", ntfyTarget(t), func(ctx context.Context, m Message) error { return sendNtfy(ctx, client, t, m) }})
	}
	for _, t := range cfg.Notify.Email {
		add(channel{"email", emailAddr(t), func(ctx context.Context, m Message) error { return sendEmail(ctx, t, m) }})
	}
	for _, t := range cfg.Notify.Matrix {
		add(channel{"matrix", t.RoomID, func(ctx context.Context, m Message) error { return sendMatrix(ctx, client, t, m) }})
	}
	for _, t := range cfg.Notify.Pushover {
		add(channel{"pushover", hostOf(pushoverURL), func(ctx context.Context, m Message) error { return sendPushover(ctx, client, t, m) }})
	}
	return out
}

func ntfyTarget(t config.Ntfy) string {
	base := t.URL
	if base == "" {
		base = "https://ntfy.sh"
	}
	return hostOf(base) + "/" + t.Topic
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// emailMode returns the TLS mode and port for an SMTP target, with defaults.
func emailMode(t config.Email) (string, int) {
	mode := t.TLS
	if mode == "" {
		mode = "starttls"
	}
	port := t.Port
	if port == 0 {
		switch mode {
		case "tls":
			port = 465
		case "none":
			port = 25
		default:
			port = 587
		}
	}
	return mode, port
}

func emailAddr(t config.Email) string {
	_, port := emailMode(t)
	return net.JoinHostPort(t.Host, strconv.Itoa(port))
}

// deliver sends every message to every channel and records one Delivery
// per channel. With no messages every channel is skipped.
func deliver(ctx context.Context, chans []channel, msgs []Message) []Delivery {
	out := make([]Delivery, 0, len(chans))
	for _, c := range chans {
		d := Delivery{Channel: c.kind, Target: c.target, Status: StatusSkipped}
		if len(msgs) > 0 {
			start := time.Now()
			var errs []error
			for _, m := range msgs {
				if err := c.send(ctx, m); err != nil {
					errs = append(errs, err)
				}
			}
			d.Duration = time.Since(start)
			d.Status = StatusSent
			if len(errs) > 0 {
				d.Status = StatusFailed
				d.Err = errors.Join(errs...)
			}
		}
		out = append(out, d)
	}
	return out
}

// deliveryErr joins the errors of all failed deliveries.
func deliveryErr(ds []Delivery) error {
	var errs []error
	for _, d := range ds {
		if d.Err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", d.Channel, d.Target, d.Err))
		}
	}
	return errors.Join(errs...)
}

// Result is the outcome part of a delivery log line, e.g.
// "sent (smtp.example.com:587, 412ms)".
func (d Delivery) Result() string {
	switch d.Status {
	case StatusSent:
		return fmt.Sprintf("sent (%s, %s)", d.Target, FormatDuration(d.Duration))
	case StatusFailed:
		return fmt.Sprintf("failed (%s, %s): %s", d.Target, FormatDuration(d.Duration), oneLine(d.Err))
	}
	return StatusSkipped
}

// FormatDuration prints short durations in milliseconds and longer ones
// in tenths of a second.
func FormatDuration(d time.Duration) string {
	if d < time.Second {
		return strconv.FormatInt(d.Milliseconds(), 10) + "ms"
	}
	return d.Round(100 * time.Millisecond).String()
}

func oneLine(err error) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(err.Error(), "\n", "; ")
}

// ScanOutcome records what notification handling did for one scan.
type ScanOutcome struct {
	Threshold  finding.Severity
	Matched    int // new active findings at or above the threshold
	Resolved   int // resolved findings reported (notify.on_resolved)
	Deliveries []Delivery
}

// Lines returns one log line per channel, e.g.
//
//	notify: email, threshold critical, 1 finding matched, sent (smtp.example.com:587, 412ms)
//	notify: email, threshold critical, 0 findings matched, skipped
func (o ScanOutcome) Lines() []string {
	var out []string
	for _, d := range o.Deliveries {
		s := fmt.Sprintf("notify: %s, threshold %s, %d %s matched", d.Channel, o.Threshold,
			o.Matched, plural(o.Matched, "finding", "findings"))
		if o.Resolved > 0 {
			s += fmt.Sprintf(", %d resolved", o.Resolved)
		}
		out = append(out, s+", "+d.Result())
	}
	return out
}

// Err joins the errors of all failed channels.
func (o ScanOutcome) Err() error { return deliveryErr(o.Deliveries) }

// DeliverScan sends the notifications for a finished scan (see Scan) and
// reports, per channel, whether it was sent, skipped or failed.
func DeliverScan(ctx context.Context, cfg *config.Config, rep, prev *report.Report, client *http.Client) ScanOutcome {
	o := ScanOutcome{Threshold: cfg.Notify.Threshold}
	if !HasTargets(cfg) || rep == nil {
		return o
	}
	selected, resolved := selectScan(cfg, rep, prev)
	o.Matched, o.Resolved = len(selected), len(resolved)
	o.Deliveries = deliver(ctx, channels(cfg, client, ""), buildScanMessages(cfg, rep, prev, selected, resolved))
	return o
}

// DeliverFailure sends the scan failure notice (see Failure) and returns
// one log line per channel.
func DeliverFailure(ctx context.Context, cfg *config.Config, hostname string, cause error, client *http.Client) []string {
	if !HasTargets(cfg) || cause == nil {
		return nil
	}
	var out []string
	for _, d := range deliver(ctx, channels(cfg, client, ""), []Message{failureMessage(hostname, cause)}) {
		out = append(out, fmt.Sprintf("notify: %s, scan failure notice, %s", d.Channel, d.Result()))
	}
	return out
}

// SampleMessage is the clearly labeled message sent by "vetctl notify test".
func SampleMessage(cfg *config.Config, hostname string, now time.Time) Message {
	return Message{
		Title: "vetctl test notification from " + hostname,
		Body: fmt.Sprintf("This is a test notification from vetctl on %s, sent by \"vetctl notify test\" at %s.\n\n"+
			"No finding triggered it. If you can read this, the channel works.\n\n"+
			"Real notifications are sent for new findings at or above threshold %s.",
			hostname, now.UTC().Format("2006-01-02 15:04:05 UTC"), cfg.Notify.Threshold),
		Severity: finding.None,
		Tags:     []string{"vetctl", "test_tube"},
	}
}

// Count returns how many channels of the given kind are configured (all
// kinds when kind is empty).
func Count(cfg *config.Config, kind string) int { return len(channels(cfg, nil, kind)) }

// SendSample sends SampleMessage through every configured channel of the
// given kind (all kinds when kind is empty), regardless of the threshold.
func SendSample(ctx context.Context, cfg *config.Config, hostname, kind string, client *http.Client) []Delivery {
	return deliver(ctx, channels(cfg, client, kind), []Message{SampleMessage(cfg, hostname, time.Now())})
}
