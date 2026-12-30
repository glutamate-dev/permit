package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/commands"
	"github.com/glutamate-dev/permit/internal/guide"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/store"
)

func decideSteps(ctx context.Context, tty io.ReadWriter, h host, set store.Settings, r request.Request) error {
	input := bufio.NewReader(tty)
	title := guide.Escape(r.Reason)
	if r.UndoOf != "" {
		title = "Undo " + r.UndoOf + " · " + title
	}
	fmt.Fprintf(tty, "%s · %d %s\n", title, len(r.Steps), plural(len(r.Steps), "step"))
	showLogin(func(key, value string) { fmt.Fprintf(tty, "  %-10s %s\n", key, guide.Escape(value)) }, set, r.Profile, r.Region)
	fmt.Fprintln(tty, "\nSteps run in order and stop on failure. Earlier changes stay in place.")
	if slices.ContainsFunc(r.Steps, func(s request.Step) bool { return s.Operation().Class == commands.Configuration }) {
		fmt.Fprintln(tty, "If OpenTofu manages these settings, change them there.")
	}
	if slices.ContainsFunc(r.Steps, func(s request.Step) bool { return s.Edit != nil && s.Edit.Variable == "" }) {
		fmt.Fprintln(tty, "Check the image source. When deployed, it can read the existing environment and use the task role.")
	}
	for {
		fmt.Fprintln(tty)
		summary, word := showSteps(tty, r)
		fmt.Fprintln(tty, "\n"+summary)
		approve := "[y] approve all"
		if r.Selected != nil || len(r.Steps) == 1 {
			approve = "[y] approve"
		}
		if word != "" {
			approve = "Type " + word + " to approve"
		}
		pick := ""
		if len(r.Steps) > 1 {
			pick = "  [p] pick"
		}
		answer := prompt(tty, input, approve+pick+"  [d] details  [n] decline  [Enter] later: ")
		first, rest, _ := strings.Cut(answer, " ")
		switch {
		case answer == "d":
			for n, s := range r.Steps {
				if r.Includes(n + 1) {
					fmt.Fprintf(tty, "\nStep %d\n", n+1)
					if s.Preview != nil && s.Preview.Previous != "" {
						fmt.Fprintln(tty, "  Before", value(s.Preview.Previous))
					}
					if s.Edit == nil {
						fmt.Fprint(tty, command(s.Args))
					} else {
						fmt.Fprintln(tty, "  "+guide.StepLine(s))
					}
				}
			}
		case first == "p" && len(r.Steps) > 1:
			if rest == "" {
				rest = prompt(tty, input, "Steps to approve, for example 1,3-5 or all: ")
			}
			if rest == "all" {
				r.Selected = nil
				continue
			}
			selected := pickSteps(rest, len(r.Steps))
			if len(selected) == 0 {
				fmt.Fprintln(tty, "Invalid selection. Still waiting. Nothing was run")
				return nil
			}
			r.Selected = selected
			if !r.ValidSelection() {
				fmt.Fprintln(tty, "Pick the preceding edit-task with its service update. Still waiting. Nothing was run")
				return nil
			}
			fmt.Fprintln(tty, "Only the steps below will run. The rest will be skipped.")
		default:
			return respond(ctx, tty, h, r, aws.Profile{}, word, answer)
		}
	}
}

func showSteps(w io.Writer, r request.Request) (string, string) {
	modify, remove, access := 0, 0, 0
	for n, step := range r.Steps {
		if !r.Includes(n + 1) {
			continue
		}
		c := step.Operation()
		mark := "~"
		switch c.Class {
		case commands.Delete:
			remove++
			mark = "-"
		case commands.Access:
			access++
			mark = "!"
		default:
			modify++
		}
		fmt.Fprintf(w, "%s %2d  ", mark, n+1)
		if p := step.Preview; p != nil {
			fmt.Fprintln(w, singleLine(p.Subject))
			for _, line := range p.Lines {
				fmt.Fprintln(w, "      "+singleLine(line))
			}
		} else {
			fmt.Fprint(w, strings.TrimPrefix(command(step.Args), "  "))
			fmt.Fprintln(w, "      "+c.Class.Meaning()+" · no live comparison or confirmation")
		}
	}
	var counts, words []string
	if modify > 0 {
		counts = append(counts, fmt.Sprintf("%d to change", modify))
	}
	if remove > 0 {
		fmt.Fprintln(w, "\n  Permit cannot undo deletions.")
	}
	for _, risk := range []struct {
		n          int
		text, word string
	}{{remove, "to delete", "delete"}, {access, "to change access", "access"}} {
		if risk.n > 0 {
			counts = append(counts, fmt.Sprintf("%d %s", risk.n, risk.text))
			word := risk.word
			if len(r.Steps) > 1 {
				word += " " + strconv.Itoa(risk.n)
			}
			words = append(words, word)
		}
	}
	return strings.Join(counts, ", "), strings.Join(words, " ")
}

func singleLine(s string) string {
	return strings.ReplaceAll(guide.Escape(s), "\n", `\n`)
}

func plural(n int, noun string) string {
	if n == 1 {
		return noun
	}
	return noun + "s"
}

func pickSteps(input string, total int) []int {
	var picked []int
	for _, part := range strings.Split(input, ",") {
		first, last, span := strings.Cut(strings.TrimSpace(part), "-")
		start, err := strconv.Atoi(first)
		if err != nil || start < 1 || start > total || len(picked) > 0 && start <= picked[len(picked)-1] {
			return nil
		}
		end := start
		if span {
			end, err = strconv.Atoi(last)
			if err != nil || end < start || end > total {
				return nil
			}
		}
		for n := start; n <= end; n++ {
			picked = append(picked, n)
		}
	}
	return picked
}
