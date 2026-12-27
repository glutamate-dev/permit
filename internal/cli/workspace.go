package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/glutamate-dev/permit/internal/audit"
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/console"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/settings"
)

func workspaceCommand(args []string, w io.Writer) error {
	command, args := args[0], args[1:]
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(w, ConsoleUsage)
		return nil
	}
	if command == "setup" && (slices.Equal(args, []string{"--scan"}) || slices.Equal(args, []string{"--scan", "--json"})) {
		home, _, err := session.LocalPaths()
		if err != nil {
			return err
		}
		hints, err := settings.ScanAWSConfig(home)
		if err != nil {
			return err
		}
		return settings.PrintScan(w, hints, len(args) == 2)
	}
	project := command == "setup" && slices.Equal(args, []string{"--project"})
	if project {
		args = nil
	}
	if command == "inspect" && (len(args) < 2 || aws.OperationIndex(args) < 0) || command != "inspect" && len(args) != 0 {
		return errors.New(ConsoleUsage)
	}
	ui := command == "console" || command == "setup"
	if ui && !session.Interactive() {
		return errors.New("interactive terminal required. Run permit help for other commands")
	}
	home, cwd, err := session.LocalPaths()
	if err != nil {
		return err
	}
	var s aws.Scope
	if command == "setup" && !project {
		s, err = settings.Checkout(home, cwd, nil)
		project = errors.Is(err, settings.ErrProjectSetup)
	} else if command != "setup" {
		s, err = settings.LaunchScope(home, cwd)
	}
	if project {
		p, err := settings.ReadProject(cwd)
		if err != nil {
			return err
		}
		s, review, err := settings.ProjectReview(home, cwd, p)
		if err != nil && !errors.Is(err, settings.ErrNoSettings) {
			return err
		}
		return console.NewProject(home, cwd, s, p, review).Run()
	}
	if command == "setup" && errors.Is(err, settings.ErrChanged) {
		// This is an explicit setup action for the current directory.
		// A stale scope never reaches a launch or a read.
		scope, review, err := settings.ReviewCheckout(home, cwd)
		if err != nil {
			return err
		}
		ui := console.New(home, cwd, scope, true)
		ui.ShowDiff(review)
		return ui.Run()
	}
	if command == "console" && errors.Is(err, settings.ErrNoSettings) {
		return console.NewPermissions(home, cwd).Run()
	}
	if ui && errors.Is(err, settings.ErrNoSettings) {
		form, err := console.FirstSetup(home, cwd, command == "setup")
		if err != nil {
			return err
		}
		return form.Run()
	}
	if err != nil {
		return err
	}
	switch command {
	case "inspect":
		j, err := audit.Start(home, cwd, "inspect", s)
		if err != nil {
			return err
		}
		data, err := broker.Inspect(context.Background(), home, s, args, j)
		if closeErr := j.Close(err != nil); closeErr != nil {
			return closeErr
		}
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		if err = json.Indent(&buf, data, "", "  "); err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, buf.String())
		return err
	case "doctor":
		return broker.Doctor(w, home, s)
	default:
		return console.New(home, cwd, s, command == "setup").Run()
	}
}
