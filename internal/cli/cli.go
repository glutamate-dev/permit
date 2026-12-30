// Package cli holds the commands of Permit.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/glutamate-dev/permit/internal/broker"
	"github.com/glutamate-dev/permit/internal/install"
	"github.com/glutamate-dev/permit/internal/ipc"
	"github.com/glutamate-dev/permit/internal/policy"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/session"
	"github.com/glutamate-dev/permit/internal/store"
)

const usage = `Permit lets Claude Code and Codex read AWS safely and ask you before a change.

  permit        answer what is waiting, or show the status
  permit on     protect every Claude Code and Codex session on this Mac
  permit off    remove everything that permit on added
  permit log    show what agents read and what you approved

For agents
  aws ...       read AWS as usual
  permit guide  what works right now, what needs an approval and what never works
  permit ask    ask for one command, an ordered change set, or a settings change
  permit list   show pending requests
  permit withdraw ID   retract a waiting request
  permit undo ID [STEP] --reason WHY   request a reviewed reversal
  permit plan   plan a change with OpenTofu and ask to apply it
  permit wait   wait for the answer`

// Exit ends with a code after everything was printed.
type Exit int

func (e Exit) Error() string { return "exit " + strconv.Itoa(int(e)) }

const stillWaiting = 4

// Run handles permit and, through the links on PATH, aws, claude and codex.
func Run(name string, args []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	switch name {
	case "aws":
		if session.Agent(home) == "" {
			return session.Start(home, name, args)
		}
		return readAWS(home, args)
	case "claude", "codex":
		if system, err := install.Here(); name == "codex" && (err != nil || !system.CodexHidden()) {
			return errors.New("Codex would not be protected, because Permit's part of " + system.Codex + " is missing.\nRun permit on again, or permit off to start Codex with your full AWS access")
		}
		return session.Start(home, name, args)
	}
	command := ""
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	agent := session.Agent(home)
	switch command {
	case "":
		if agent != "" {
			return relay(home, []string{"guide"})
		}
		return overview(home)
	case "guide", "plan", "ask", "undo", "list", "withdraw":
		if agent != "" || command == "guide" || command == "list" || command == "withdraw" {
			return relay(home, append([]string{command}, args...))
		}
		return askAndReview(home, append([]string{command}, args...))
	case "wait":
		return wait(home, args)
	case "on", "off", "log":
		if agent != "" {
			return policy.Denied("Only the person can run permit " + command + ", in their own terminal")
		}
		switch command {
		case "on":
			return turnOn(args)
		case "off":
			return turnOff(args)
		}
		return showLog(home, args)
	case "helper":
		return helper(home)
	case "codex-file":
		fmt.Print(install.Requirements())
		return nil
	case "help", "--help", "-h":
		fmt.Println(usage)
		return nil
	}
	return policy.UsageError("Unknown command " + strconv.Quote(command) + "\n\n" + usage)
}

// send passes a command to the helper.
func send(home string, args []string) (json.RawMessage, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	agent := session.Agent(home)
	if agent == "" {
		agent = "you"
	}
	if len(args) > 2 && args[0] == "ask" {
		args = withLogin(args)
	}
	return ipc.Exchange(ipc.Dir(home), ipc.Request{Args: args, Dir: dir, Agent: agent})
}

func relay(home string, args []string) error {
	data, err := send(home, args)
	if err != nil {
		return err
	}
	var answer broker.Text
	if json.Unmarshal(data, &answer) != nil {
		return errAnswer
	}
	fmt.Println(answer.Text)
	return nil
}

// askAndReview is for a person who makes a request in their own terminal.
func askAndReview(home string, args []string) error {
	data, err := send(home, args)
	if err != nil {
		return err
	}
	var answer broker.Text
	if json.Unmarshal(data, &answer) != nil || answer.Request == "" {
		return errAnswer
	}
	s := store.Store{Home: home}
	if args[0] == "plan" {
		fmt.Fprintln(os.Stderr, "Planning. This changes nothing")
	}
	for {
		r, err := s.Request(answer.Request)
		if err != nil {
			return err
		}
		if r.Status != request.Planning {
			if r.Status == request.Waiting {
				return review(home, []request.Request{r})
			}
			fmt.Println(r.View(time.Now()).Text)
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// Agents stop a command after ten minutes at most.
const longestWait = 9 * time.Minute

func wait(home string, args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return policy.UsageError("usage: permit wait ID")
	}
	started := time.Now()
	for {
		data, err := send(home, []string{"status", args[0]})
		if err != nil {
			return err
		}
		var v request.View
		if json.Unmarshal(data, &v) != nil {
			return errAnswer
		}
		over := v.Status.Over()
		if !over && time.Since(started) < longestWait {
			time.Sleep(2 * time.Second)
			continue
		}
		fmt.Println(v.Text)
		if len(v.Result) > 0 {
			if err := (Presentation{}).Print(v.Result, os.Stdout, os.Stderr); err != nil {
				return err
			}
		}
		switch {
		case !over:
			return Exit(stillWaiting)
		case v.Status == request.Done:
			return nil
		case v.Status == request.Declined || v.Status == request.Expired || v.Status == request.Withdrawn:
			return Exit(3)
		}
		return Exit(1)
	}
}

// helper runs in the background, started by launchd.
func helper(home string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	h := broker.NewHost(home)
	// After an update, launchd starts the new version.
	if program, err := os.Executable(); err == nil {
		before, _ := os.Stat(program)
		go func() {
			for range time.Tick(30 * time.Second) {
				if now, err := os.Stat(program); before != nil && err == nil && !os.SameFile(now, before) && !h.Busy() {
					stop()
				}
			}
		}()
	}
	return h.Serve(ctx, ipc.Dir(home))
}
