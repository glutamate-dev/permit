package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/session"
)

func status(args []string, w io.Writer) error {
	return statusAt("", args, w)
}

func statusAt(home string, args []string, w io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	since := fs.Duration("since", 24*time.Hour, "recent activity")
	timeline := fs.Bool("events", false, "show individual outcomes in time order")
	request := fs.String("request", "", "show a request and its related evidence")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(w, audit.StatusUsage)
		return nil
	} else if err != nil || fs.NArg() != 0 || *since <= 0 || *timeline && *request != "" {
		return errors.New(audit.StatusUsage)
	}
	var err error
	if home == "" {
		home, _, err = session.LocalPaths()
		if err != nil {
			return err
		}
	}
	var report audit.Report
	cutoff := time.Now().Add(-*since)
	if *request != "" {
		explicit := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "since" {
				explicit = true
			}
		})
		if !explicit {
			cutoff = time.Time{}
		}
		report, err = audit.RequestActivity(home, cutoff, *request)
	} else {
		report, err = audit.ReadActivity(home, cutoff, *timeline)
	}
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(w).Encode(report)
	}
	_, err = io.WriteString(w, report.Text())
	return err
}
