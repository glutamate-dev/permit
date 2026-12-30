// Package guide tells agents what works, what needs an approval and what never
// works. A test compares its examples with what the code decides.
package guide

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/mask"
	"github.com/glutamate-dev/permit/internal/request"
	"github.com/glutamate-dev/permit/internal/tofu"
)

// Examples of each verdict.
var (
	runs    = []string{"ecs describe-services", "cloudwatch get-metric-data", "ec2 describe-instances", "iam get-role"}
	content = []string{"logs filter-log-events", "dynamodb scan", "sqs receive-message"}
	changes = []string{"ecs update-service", "ecs register-task-definition", "elbv2 modify-rule", "elbv2 delete-target-group", "rds reboot-db-instance", "ec2 terminate-instances", "iam attach-role-policy"}
	never   = []string{"secretsmanager get-secret-value", "ssm get-parameter", "sts assume-role", "sso login", "s3 cp"}
)

const (
	claude = "claude"
	codex  = "codex"
)

// Start is what an agent knows from its first message on. It stays short,
// because it is part of every session. Codex reads it from a fixed file, so it
// holds nothing that can change.
func Start(agent string) string {
	text := `AWS access in this session goes through Permit, which the person installed on purpose. You have no AWS login, and ~/.aws is hidden.
- Reads run directly. Use aws as usual, for example: aws ecs list-clusters. Secrets in the answers are masked.
- Every change needs approval. Use permit ask --reason "why" -- aws SERVICE OPERATION ... and repeat -- aws ... for related steps in order. Ask separately for stored content such as logs.
- For resources that OpenTofu manages, edit the files and run: permit plan DIR --reason "why"
- Use permit list to see pending requests, permit withdraw ID to retract one, and permit wait ID for the result. Check any unverified effect with a read. Never repeat an unclear change.
- Secrets, logins and sign-in are never available. Say what you need instead of looking for a way around Permit.
- If the person wants to change what you may do, use permit ask connect, allow or deny. They confirm it in their own terminal.
Run permit guide before your first AWS command. It lists the connected profiles and what is allowed right now.`
	switch agent {
	case claude:
		text += "\nRun permit wait with a timeout of 10 minutes, or in the background."
	case codex:
		text += "\n" + `When a command needs network access, request exactly that: sandbox_permissions "with_additional_permissions" with additional_permissions {"network":{"enabled":true}}. A command with "require_escalated" has no network here. aws and permit work inside the sandbox and need neither.`
	}
	return text
}

// Full is the current state for permit guide. others are the profiles on this
// Mac, connected or not.
func Full(set aws.Settings, others []string, waiting []request.Request) string {
	var out strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }
	line("Connected AWS profiles")
	connected := map[string]bool{}
	for _, p := range set.Profiles {
		connected[p.Name] = true
		role := ""
		if p.Role != "" {
			role = " · role " + p.Role
		}
		line("  %s · account %s · %s%s", p.Name, p.Account, p.Region, role)
	}
	if len(set.Profiles) == 0 {
		line("  none yet, so no aws command works")
	} else if len(set.Profiles) > 1 {
		line("  Choose one with --profile")
	}
	var rest []string
	for _, name := range others {
		if !connected[name] {
			rest = append(rest, name)
		}
	}
	if len(rest) > 0 {
		line("  Also on this Mac: %s", strings.Join(rest, ", "))
		line("  Ask for one with: permit ask connect %s", rest[0])
	}
	line("\nRuns directly")
	line("  Commands that only read, in any region: %s", list(runs))
	if len(set.Allow) > 0 {
		line("  Allowed by the person: %s", list(set.Allow))
	}
	line("\nNeeds an approval each time")
	line("  Reads of stored content: %s", list(content))
	line("  Changes: %s", list(changes))
	line("    permit ask --reason \"why\" -- aws ecs update-service --cluster demo ...")
	line("  Group related changes for one review. Repeat -- aws ... in order with the same profile and region, up to %d steps.", request.MaxSteps)
	line("  The person can pick steps. Leave skipped steps alone. Permit stops at the first failure or unclear result.")
	line("  To copy an ECS task definition while keeping hidden values in place, use")
	line("    permit ask --reason \"why\" -- edit-task FAMILY:REV --container NAME --image IMAGE")
	line("  Or replace --image IMAGE with --env NAME=VALUE. This registers a revision. To deploy that exact revision, append")
	line("    -- aws ecs update-service --cluster CLUSTER --service NAME --task-definition @previous")
	line("  Use JSON for ELB forwarding actions. Permit checks supported resources before review and confirms changes with reads.")
	line("  permit list shows pending requests. permit withdraw ID retracts a waiting request.")
	line("  permit wait ID reports each result. Where offered, permit undo ID [STEP] --reason \"why\" asks for a new review.")
	line("  Lasting changes with OpenTofu. Edit the files, then:")
	line("    permit plan DIR --reason \"why\"")
	line("  To run one kind of read without asking from now on:")
	line("    permit ask allow \"logs filter-log-events\"")
	line("\nNever possible")
	line("  Secrets, logins and commands that exist only in the AWS CLI: %s", list(never))
	if len(set.Deny) > 0 {
		line("  Switched off by the person: %s", list(set.Deny))
	}
	line("  A profile gives no more than its AWS role allows. Permit cannot extend that.")
	line("\nGood to know")
	line("  %s stands for a hidden value. The names of hidden fields are in _permitMasked.", mask.Text)
	line("  Lists stop after 1000 items. _permitTruncated says so, and --starting-token continues.")
	line("  Write option names in full. Files cannot be loaded with file://.")
	line("  The person answers requests by running permit in their own terminal. You cannot approve them.")
	line("  A request works once and expires after a day. If it was declined, do not ask for the same again.")
	line("  The first tofu init in a directory needs the person's login, so ask them to run it.")
	if len(waiting) > 0 {
		line("\nWaiting for the person")
		for _, r := range waiting {
			line("  %s · %s", r.ID, Title(r))
		}
	}
	return strings.TrimSpace(out.String())
}

func list(names []string) string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = "aws " + name
	}
	return strings.Join(out, ", ")
}

// Title describes a request in one line without secrets. The history keeps it.
func Title(r request.Request) string {
	place := func(p request.Place) string { return tofu.Printable(p.Target.Dir) }
	switch r.Kind {
	case request.Connect:
		return "connect the profile " + r.Profile
	case request.Disconnect:
		return "disconnect the profile " + r.Profile
	case request.Allow:
		return "allow " + list(r.Names)
	case request.Deny:
		return "switch off " + list(r.Names)
	case request.ChangeSet:
		prefix := ""
		if r.UndoOf != "" {
			prefix = "undo " + r.UndoOf + " · "
		}
		if len(r.Steps) == 1 {
			return prefix + StepLine(r.Steps[0])
		}
		if r.Selected != nil {
			return fmt.Sprintf("%sAWS change set · steps %s of %d", prefix, numbers(r.Selected), len(r.Steps))
		}
		return fmt.Sprintf("%sAWS change set · %d steps", prefix, len(r.Steps))
	case request.Command:
		if c, err := aws.Check(r.Args); err == nil && !c.Class.Changes() {
			return "aws " + c.Name
		}
	case request.Directory:
		return "use the OpenTofu directory " + place(*r.Place)
	case request.Plan:
		if r.Changes.Digest == "" {
			return "OpenTofu plan for " + place(r.Changes.Place)
		}
		return "OpenTofu plan for " + place(r.Changes.Place) + ": " + r.Changes.Plan.Summary()
	}
	return Line(r.Args)
}

// StepLine never contains values copied from a live task definition.
func StepLine(s request.Step) string {
	if s.Edit == nil {
		return Line(s.Args)
	}
	e := s.Edit
	field := "image=" + mask.String(e.Value)
	if e.Variable != "" {
		field = e.Variable + "=" + mask.Text
	}
	return Line([]string{"ecs", "register-task-definition"}) + " from " + e.Source + " · " + e.Container + " · " + Quote(field)
}

func Pending(all []request.Request) string {
	if len(all) == 0 {
		return "No requests pending"
	}
	var out strings.Builder
	for _, r := range all {
		fmt.Fprintf(&out, "%s · %s · %s", r.ID, r.Status, Title(r))
		if r.Profile != "" {
			fmt.Fprintf(&out, " · %s", r.Profile)
			if r.Region != "" {
				fmt.Fprintf(&out, " · %s", r.Region)
			}
		}
		if r.Reason != "" {
			fmt.Fprintf(&out, " · %s", mask.String(r.Reason))
		}
		out.WriteByte('\n')
	}
	return Escape(strings.TrimSpace(out.String()))
}

func numbers(steps []int) string {
	var out []string
	for _, step := range steps {
		out = append(out, strconv.Itoa(step))
	}
	return strings.Join(out, ", ")
}

func Completed(done, skipped int) string {
	return fmt.Sprintf("Approved. %d completed, %d skipped. See each step for what Permit verified", done, skipped)
}

func Stopped(step, done int, reason string) string {
	return fmt.Sprintf("Stopped at step %d. %d completed. %s", step, done, strings.TrimSuffix(reason, ". Nothing was changed"))
}

func Undo(id string, steps []int) string {
	if len(steps) == 0 {
		return ""
	}
	what, more := "step "+numbers(steps), ""
	if len(steps) > 1 {
		what = "steps " + numbers(steps)
		more = ". Add a step number after the ID for just one"
	}
	return "\nTo request undo for " + what + ", use permit undo " + id + " --reason \"why\"" + more
}

var (
	plain        = regexp.MustCompile(`^[A-Za-z0-9_./:=,@%+-]+$`)
	secretOption = regexp.MustCompile(`(?i)(password|passwd|passphrase|secret|token|credential|private-?key|auth-?key|api-?key|user-data)`)
)

// Quote makes every argument unambiguous. It also disarms control characters.
func Quote(arg string) string {
	if plain.MatchString(arg) {
		return arg
	}
	return strconv.Quote(arg)
}

const maxLine = 500

// Line prints a command without recognized secrets.
func Line(args []string) string {
	out := "aws"
	hide := false
	for _, arg := range args {
		name, value, inline := strings.Cut(arg, "=")
		switch {
		case !strings.HasPrefix(arg, "--"):
			// One more value of the option before it.
			if name, value = "", mask.String(arg); hide {
				value = mask.Text
			}
		case inline:
			// The value alone, since it can be a document.
			hide = secretOption.MatchString(name)
			if name, value = name+"=", mask.String(value); hide {
				value = mask.Text
			}
		default:
			hide = secretOption.MatchString(name)
		}
		out += " " + Quote(name+value)
	}
	if runes := []rune(out); len(runes) > maxLine {
		return string(runes[:maxLine]) + " ..."
	}
	return out
}

// Escape disarms control characters in a text of several lines.
func Escape(text string) string {
	var out strings.Builder
	for _, r := range text {
		if r == '\n' || unicode.IsPrint(r) {
			out.WriteRune(r)
		} else {
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.String()
}
