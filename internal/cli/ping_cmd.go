package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/spf13/cobra"
)

// PingSummary holds aggregate statistics across a gotunnel ping run.
type PingSummary struct {
	Sent      int     `json:"sent"`
	Received  int     `json:"received"`
	Missed    int     `json:"missed"`
	MissedPct float64 `json:"missed_pct"`
	MinMs     float64 `json:"min_ms,omitempty"`
	AvgMs     float64 `json:"avg_ms,omitempty"`
	MaxMs     float64 `json:"max_ms,omitempty"`
	JitterMs  float64 `json:"jitter_ms,omitempty"`
}

// PingJSONOutput is the structured output emitted by `gotunnel ping --json`.
type PingJSONOutput struct {
	Probes  []admin.PingResponse       `json:"probes"`
	Summary PingSummary                `json:"summary"`
	Targets *admin.TargetCheckResponse `json:"targets,omitempty"`
}

func newPingCmd(opts *GlobalOptions) *cobra.Command {
	var (
		socketPath  string
		count       int
		interval    time.Duration
		timeout     time.Duration
		allSessions bool
		targets     bool
		asJSON      bool
	)

	cmd := &cobra.Command{
		Use:   "ping [name]",
		Short: "Probe end-to-end tunnel latency through the encrypted data path",
		Long:  "Send on-demand data-path echo probes through the encrypted GoTunnel session pool, and optionally verify upstream target reachability via Exit (--targets).",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sock, err := resolveAdminSocket(cmd, opts, socketPath, args, "ping")
			if err != nil {
				return err
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			timeout = admin.ClampProbeTimeout(timeout, 3*time.Second)
			if interval <= 0 {
				interval = time.Second
			}

			client := admin.NewClient(sock)
			out := cmd.OutOrStdout()
			useColor := colorEnabled(isTerminal(out))

			return runPing(ctx, client, out, pingRunOptions{
				Count:       count,
				Interval:    interval,
				Timeout:     timeout,
				AllSessions: allSessions,
				Targets:     targets,
				AsJSON:      asJSON,
				UseColor:    useColor,
			})
		},
	}

	cmd.Flags().StringVarP(&socketPath, "socket", "s", "", "path to GoTunnel admin Unix socket")
	cmd.Flags().IntVarP(&count, "count", "n", 5, "number of echo probes to send (0 for continuous until Ctrl+C)")
	cmd.Flags().DurationVarP(&interval, "interval", "i", time.Second, "delay between probes")
	cmd.Flags().DurationVarP(&timeout, "timeout", "t", 3*time.Second, "per-probe timeout (clamped to 200ms..10s)")
	cmd.Flags().BoolVar(&allSessions, "all-sessions", false, "probe every non-draining live session in the pool")
	cmd.Flags().BoolVar(&targets, "targets", false, "also verify TCP reachability of configured forwarding targets via Exit")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print structured JSON output")
	return cmd
}

type pingRunOptions struct {
	Count       int
	Interval    time.Duration
	Timeout     time.Duration
	AllSessions bool
	Targets     bool
	AsJSON      bool
	UseColor    bool
}

func runPing(ctx context.Context, client *admin.Client, out io.Writer, opt pingRunOptions) error {
	var (
		probes      []admin.PingResponse
		sent        int
		received    int
		rtts        []float64
		unsupported bool
	)

	for seq := 1; opt.Count == 0 || seq <= opt.Count; seq++ {
		if ctx.Err() != nil {
			break
		}

		sent++
		reqCtx, cancel := context.WithTimeout(ctx, opt.Timeout+2*time.Second)
		resp, err := client.FetchPing(reqCtx, opt.Timeout, opt.AllSessions)
		cancel()

		if err != nil {
			if ctx.Err() != nil {
				// Interrupted mid-flight: do not count as a missed probe if cancelled before reply.
				sent--
				break
			}
			failResp := admin.PingResponse{OK: false, Error: err.Error()}
			probes = append(probes, failResp)
			if !opt.AsJSON {
				_, _ = fmt.Fprintf(out, "seq=%d  %s\n", seq, colorText(opt.UseColor, "\033[31m", "error: "+err.Error()))
			}
		} else {
			probes = append(probes, *resp)
			if resp.Unsupported {
				unsupported = true
				if !opt.AsJSON {
					_, _ = fmt.Fprintf(out, "seq=%d  %s (%s)\n", seq,
						colorText(opt.UseColor, "\033[33m", "unsupported"), resp.Error)
				}
				break
			}
			if resp.OK {
				received++
				rtts = append(rtts, resp.RTTMs)
			}
			if !opt.AsJSON {
				printProbeLine(out, seq, resp, opt.AllSessions, opt.UseColor)
			}
		}

		if opt.Count > 0 && seq >= opt.Count {
			break
		}
		timer := time.NewTimer(opt.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			goto done
		case <-timer.C:
		}
	}

done:
	summary := computePingSummary(sent, received, rtts)

	var targetResp *admin.TargetCheckResponse
	if opt.Targets {
		// Use a fresh short context so target check still runs if probes finished normally.
		tCtx, cancel := context.WithTimeout(context.Background(), opt.Timeout+3*time.Second)
		tr, err := client.FetchTargetChecks(tCtx, opt.Timeout)
		cancel()
		if err != nil {
			targetResp = &admin.TargetCheckResponse{Error: err.Error()}
		} else {
			targetResp = tr
		}
	}

	if opt.AsJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(PingJSONOutput{
			Probes:  probes,
			Summary: summary,
			Targets: targetResp,
		})
	} else {
		printPingSummary(out, summary, opt.UseColor)
		if targetResp != nil {
			printTargetChecks(out, targetResp, opt.UseColor)
		}
	}

	if unsupported {
		return errors.New("tunnel ping unsupported by peer")
	}
	if sent > 0 && received == 0 {
		return fmt.Errorf("all %d tunnel ping probes failed", sent)
	}
	return nil
}

func computePingSummary(sent, received int, rtts []float64) PingSummary {
	missed := sent - received
	if missed < 0 {
		missed = 0
	}
	var missedPct float64
	if sent > 0 {
		missedPct = (float64(missed) / float64(sent)) * 100.0
	}
	sum := PingSummary{
		Sent:      sent,
		Received:  received,
		Missed:    missed,
		MissedPct: missedPct,
	}
	if len(rtts) == 0 {
		return sum
	}
	minV := math.MaxFloat64
	maxV := 0.0
	total := 0.0
	jitterSum := 0.0
	for i, v := range rtts {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		total += v
		if i > 0 {
			jitterSum += math.Abs(v - rtts[i-1])
		}
	}
	sum.MinMs = minV
	sum.AvgMs = total / float64(len(rtts))
	sum.MaxMs = maxV
	if len(rtts) > 1 {
		sum.JitterMs = jitterSum / float64(len(rtts)-1)
	}
	return sum
}

func printProbeLine(w io.Writer, seq int, resp *admin.PingResponse, allSessions bool, useColor bool) {
	if allSessions && len(resp.Sessions) > 0 {
		parts := make([]string, 0, len(resp.Sessions))
		okCnt := 0
		for _, s := range resp.Sessions {
			if s.OK {
				okCnt++
				parts = append(parts, fmt.Sprintf("%s=%.1fms", s.SessionID, s.RTTMs))
			} else {
				parts = append(parts, fmt.Sprintf("%s=%s", s.SessionID, colorText(useColor, "\033[31m", "FAIL")))
			}
		}
		status := fmt.Sprintf("(%d/%d ok, avg=%.1fms)", okCnt, len(resp.Sessions), resp.RTTMs)
		_, _ = fmt.Fprintf(w, "seq=%-3d %s  %s\n", seq, strings.Join(parts, "  "), status)
		return
	}

	sessLabel := resp.SessionID
	if sessLabel == "" {
		sessLabel = "-"
	}
	if resp.OK {
		_, _ = fmt.Fprintf(w, "seq=%-3d session=%-10s rtt=%-9s pool=%d/%d\n",
			seq,
			sessLabel,
			colorText(useColor, "\033[32m", fmt.Sprintf("%.1f ms", resp.RTTMs)),
			resp.HealthySessions,
			resp.TotalSessions,
		)
		return
	}
	errMsg := resp.Error
	if errMsg == "" {
		errMsg = "probe failed"
	}
	_, _ = fmt.Fprintf(w, "seq=%-3d session=%-10s %s  pool=%d/%d\n",
		seq,
		sessLabel,
		colorText(useColor, "\033[31m", "FAIL: "+errMsg),
		resp.HealthySessions,
		resp.TotalSessions,
	)
}

func printPingSummary(w io.Writer, sum PingSummary, useColor bool) {
	_, _ = fmt.Fprintf(w, "\nSummary: %d sent, %d received, %d missed (%.1f%% missed)\n",
		sum.Sent, sum.Received, sum.Missed, sum.MissedPct)
	if sum.Received > 0 {
		_, _ = fmt.Fprintf(w, "RTT:     min=%.1fms  avg=%.1fms  max=%.1fms  jitter=%.1fms\n",
			sum.MinMs, sum.AvgMs, sum.MaxMs, sum.JitterMs)
	} else if sum.Sent > 0 {
		_, _ = fmt.Fprintf(w, "RTT:     %s\n", colorText(useColor, "\033[31m", "no successful replies"))
	}
}

func printTargetChecks(w io.Writer, resp *admin.TargetCheckResponse, useColor bool) {
	_, _ = fmt.Fprintf(w, "\nTarget Reachability (via Exit)\n")
	if resp.Unsupported {
		_, _ = fmt.Fprintf(w, "  %s (%s)\n", colorText(useColor, "\033[33m", "unsupported"), resp.Error)
		return
	}
	if resp.Error != "" && len(resp.Targets) == 0 {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", colorText(useColor, "\033[31m", "error"), resp.Error)
		return
	}
	if len(resp.Targets) == 0 {
		_, _ = fmt.Fprintf(w, "  (no forwarding rules configured)\n")
		return
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  RULE\tTARGET\tSTATUS\tRTT / DETAIL")
	for _, t := range resp.Targets {
		targetLabel := t.Target
		if targetLabel == "" {
			targetLabel = "-"
		}
		if t.RangeFirstPortOnly {
			targetLabel += " (first port only)"
		}
		var statusStr, detailStr string
		switch {
		case t.Status == "unsupported":
			statusStr = colorText(useColor, "\033[33m", "UNSUPPORTED")
			detailStr = t.Error
		case t.OK:
			statusStr = colorText(useColor, "\033[32m", "OK")
			detailStr = fmt.Sprintf("%.1f ms", t.RTTMs)
		default:
			statusStr = colorText(useColor, "\033[31m", "FAIL")
			detailStr = t.Error
		}
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", t.Rule, targetLabel, statusStr, detailStr)
	}
	_ = tw.Flush()
}

func colorText(enabled bool, code, text string) string {
	if !enabled {
		return text
	}
	return code + text + "\033[0m"
}
