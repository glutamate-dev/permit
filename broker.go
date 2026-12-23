package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// The broker owns the profile, region and CLI process. Only this process
// interprets requests as permissions. A modified client gets the same checks.
type broker struct {
	scope
	call reader
}

func (b broker) execute(args []string) ([]byte, error) {
	return b.tracked(args, nil)
}

func (b broker) tracked(args []string, j *journal) ([]byte, error) {
	cmd, err := b.command(args)
	if recordErr := j.decision(args, err); recordErr != nil {
		return nil, recordErr
	}
	if err != nil {
		return nil, err
	}
	return j.outcome(b.runApproved(cmd))
}

func (b broker) runApproved(cmd []string) ([]byte, error) {
	if cmd[0] == "ecs" && cmd[1] == "service-status" {
		b.Cluster = cmd[3]
		return b.serviceStatus()
	}
	return b.checkedRead(cmd)
}

var roleIDPattern = regexp.MustCompile(`^AROA[A-Z0-9]{12,60}$`)
var roleNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_+=,.@-]{1,64}$`)
var errRoleChanged = errors.New("Permit stopped: unexpected AWS role. Check the profile outside Permit")

type verifiedRole struct{ id, name string }

// Keep the role session name and the full ARN on the host. A role ID
// survives session refresh, but changes when a role is deleted and recreated.
func (b broker) verifyIdentity() (verifiedRole, error) {
	if err := b.validateLocal(); err != nil {
		return verifiedRole{}, err
	}
	data, err := b.call("sts", "get-caller-identity")
	if err != nil {
		return verifiedRole{}, err
	}
	var id identity
	if json.Unmarshal(data, &id) != nil || id.Account != b.Account {
		return verifiedRole{}, errors.New("Permit stopped: unexpected AWS account or invalid STS response")
	}
	var role verifiedRole
	if resource, ok := strings.CutPrefix(id.Arn, "arn:aws:sts::"+b.Account+":assumed-role/"); ok {
		name, session, _ := strings.Cut(resource, "/")
		unique, suffix, _ := strings.Cut(id.UserId, ":")
		if !roleIDPattern.MatchString(unique) || !roleNamePattern.MatchString(name) || session == "" || suffix != session {
			return role, errors.New("Permit stopped: invalid assumed-role response")
		}
		role = verifiedRole{unique, name}
	}
	if b.RoleID != "" && b.RoleID != role.id {
		return verifiedRole{}, errRoleChanged
	}
	return role, nil
}

// cmd must be constructed by the broker after validation.
func (b broker) checkedRead(cmd []string) ([]byte, error) {
	if _, err := b.verifyIdentity(); err != nil {
		return nil, err
	}
	if cmd[0] == "sts" {
		return json.Marshal(map[string]string{"Account": b.Account})
	}
	data, err := b.call(cmd...)
	if err != nil {
		return nil, err
	}
	return operations[cmd[0]+" "+cmd[1]].project(data)
}

const maxOutput = 8 << 20

type limitedOutput struct{ buf bytes.Buffer }

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > maxOutput-w.buf.Len() {
		return 0, errors.New("response too large")
	}
	return w.buf.Write(p)
}

func (s scope) hostCLI(ctx context.Context, home, cli string) reader {
	return func(args ...string) ([]byte, error) {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		fixed := []string{"--profile", s.Profile, "--region", s.Region, "--no-cli-pager", "--no-paginate", "--output", "json", "--color", "off"}
		if slices.Contains(args, "--max-items") || args[0] == "ecs" && args[1] == "list-services" {
			// Only validated, bounded counts on catalogued single-result paginators.
			fixed = slices.DeleteFunc(fixed, func(arg string) bool { return arg == "--no-paginate" })
		}
		if args[0] == "ecs" && args[1] == "list-services" {
			// ECS defaults to ten names. Bound automatic pagination and keep
			// continuation tokens out of client input and output.
			args = append(args, "--page-size", "100", "--max-items", "100")
		}
		cmd := exec.CommandContext(c, cli, append(fixed, args...)...)
		cmd.Dir = home
		cmd.Env = hostEnv(home)
		var diagnostic limitedOutput
		write := args[0] == "ecs" && args[1] == "update-service"
		if write {
			// A lost response to a forced deployment must never cause a retry.
			cmd.Env = append(cmd.Env, "AWS_MAX_ATTEMPTS=1")
			cmd.Stderr = &diagnostic
		}
		var out limitedOutput
		cmd.Stdout = &out
		cmd.WaitDelay = time.Second
		if err := cmd.Run(); err != nil {
			if write && c.Err() == nil && rejectedWrite(err, &out, &diagnostic, true) {
				return nil, errWriteRejected
			}
			return nil, fmt.Errorf("AWS %s %s failed. Check host login, permissions, timeout or response size", args[0], args[1])
		}
		return out.buf.Bytes(), nil
	}
}

// File transport works with network-disabled agent sandboxes. Requests are
// published by rename in a private, per-launch directory outside the checkout.
// The broker never follows a client-provided path or overwrites existing data.
type request struct {
	Args []string
	Sent time.Time
}
type reply struct {
	Data    json.RawMessage
	Error   string
	Problem *requestError  `json:",omitempty"`
	Notices []changeNotice `json:",omitempty"`
}

var requestName = regexp.MustCompile(`^request-[0-9]+\.json$`)
var unavailable = errors.New("Permit session unavailable. Start a fresh permit local session")

// The host chooses one handler at launch. No request can switch providers.
type requestHandler func([]string, *journal) ([]byte, error)

func (handle requestHandler) serve(ctx context.Context, dir *os.Root, log io.Writer, j *journal) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d, err := dir.Open(".")
			if err != nil {
				return
			}
			entries, _ := d.ReadDir(-1)
			d.Close()
			for _, e := range entries {
				if ctx.Err() != nil {
					return
				}
				if e.Type().IsRegular() && requestName.MatchString(e.Name()) {
					handle.process(dir, e.Name(), log, j)
				}
			}
		}
	}
}

func (handle requestHandler) process(dir *os.Root, name string, log io.Writer, j *journal) {
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	f.Close()
	if dir.Remove(name) != nil {
		return
	}
	var req request
	res := reply{Error: "invalid or expired Permit request"}
	if err == nil && len(raw) <= 8192 && json.Unmarshal(raw, &req) == nil && time.Since(req.Sent) >= 0 && time.Since(req.Sent) < 45*time.Second {
		data, err := handle(req.Args, j)
		if err != nil {
			res.Error = err.Error()
			errors.As(err, &res.Problem)
		} else {
			res = reply{Data: data}
		}
		action := actionName(req.Args)
		res.Notices = j.takeNotices(req.Args)
		status := "ok"
		if err != nil {
			status = "failed"
			if requestCode(err) == "usage" {
				status = "invalid"
			} else if errors.Is(err, errDenied) {
				status = "denied"
			}
		}
		fmt.Fprintf(log, "Permit %s %s · %s\n", time.Now().UTC().Format(time.RFC3339), action, status)
	}
	out, err := dir.OpenFile(name+".reply", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer out.Close()
	json.NewEncoder(out).Encode(res)
}

func awsHelpRequest(args []string) bool {
	return len(args) == 0 || len(args) <= 3 && (args[len(args)-1] == "help" || args[len(args)-1] == "--help")
}

func client(dir string, args []string, w io.Writer) error {
	if awsHelpRequest(args) {
		return clientHelp(dir, args, w)
	}
	if !filepath.IsAbs(dir) {
		return unavailable
	}
	cmd, format, err := parseOutput(args)
	if err != nil {
		return err
	}
	return sendRequest(dir, cmd, format, w)
}

func sendRequest(dir string, cmd []string, format presentation, w io.Writer) error {
	if !filepath.IsAbs(dir) {
		return unavailable
	}
	data, err := json.Marshal(request{cmd, time.Now()})
	if err != nil || len(data) > 8192 {
		return errDenied
	}
	tmp, err := os.CreateTemp(dir, "request-")
	if err != nil {
		return unavailable
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	path := tmp.Name() + ".json"
	if err != nil || closeErr != nil || os.Rename(tmp.Name(), path) != nil {
		return unavailable
	}
	defer os.Remove(path)
	defer os.Remove(path + ".reply")
	timeout := 90 * time.Second
	if len(cmd) == 3 && cmd[0] == "changes" && cmd[1] == "propose" {
		timeout = 5 * time.Minute
	}
	if len(cmd) == 3 && (cmd[0] == "redshift" || cmd[0] == "mysql") && cmd[1] == "query" {
		// Allow for queueing (45s), four AWS calls (20s each) and
		// the bounded database session (40s) before discarding a reply.
		timeout = 3 * time.Minute
	}
	if cmd[0] == "git" {
		// Allow for queueing (45s), one bounded host request (4m) and the
		// final check of an uncertain push (20s).
		timeout = 6 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(75 * time.Millisecond)
		raw, err := os.ReadFile(path + ".reply")
		if os.IsNotExist(err) {
			if _, err = os.Stat(dir); err != nil {
				return unavailable
			}
			continue
		}
		if err != nil {
			return unavailable
		}
		if !bytes.HasSuffix(raw, []byte("\n")) {
			continue
		}
		var res reply
		if json.Unmarshal(raw, &res) != nil {
			return unavailable
		}
		for _, notice := range res.Notices {
			notice.print(os.Stderr)
		}
		if res.Problem != nil {
			return res.Problem
		}
		if res.Error != "" {
			return errors.New(res.Error)
		}
		return format.print(res.Data, w, os.Stderr)
	}
	return unavailable
}

// Use only validated service names from the pinned cluster. Tasks can change
// between requests, so missing descriptions are explicitly unknown.
func (b broker) serviceStatus() ([]byte, error) {
	data, err := b.execute([]string{"ecs", "list-services", "--cluster", b.Cluster})
	if err != nil {
		return nil, err
	}
	var list struct {
		ARNs      []string `json:"serviceArns"`
		Truncated bool     `json:"_permitTruncated"`
		Omitted   []string `json:"_permitOmitted"`
	}
	invalid := errors.New("unexpected ECS inventory response")
	if json.Unmarshal(data, &list) != nil || list.ARNs == nil || len(list.ARNs) > 100 || len(list.Omitted) > 0 {
		return nil, invalid
	}
	prefix := "arn:aws:ecs:" + b.Region + ":" + b.Account + ":service/"
	names := make([]string, 0, len(list.ARNs))
	seen := map[string]bool{}
	for _, arn := range list.ARNs {
		id, ok := strings.CutPrefix(arn, prefix)
		name := strings.TrimPrefix(id, b.Cluster+"/")
		if !ok || !simpleID.MatchString(name) || seen[name] {
			return nil, invalid
		}
		names = append(names, name)
		seen[name] = true
	}
	slices.Sort(names)
	type counts struct {
		Name    string `json:"serviceName"`
		Status  string `json:"status"`
		Running *int   `json:"runningCount"`
		Desired *int   `json:"desiredCount"`
		Pending *int   `json:"pendingCount"`
	}
	result := make([]counts, 0, len(names))
	missing := []string{}
	omitted := false
	for batch := range slices.Chunk(names, 10) {
		cmd := append([]string{"ecs", "describe-services", "--cluster", b.Cluster, "--services"}, batch...)
		data, err = b.checkedRead(cmd)
		if err != nil {
			return nil, err
		}
		var page struct {
			Services []counts
			Omitted  []string `json:"_permitOmitted"`
		}
		if json.Unmarshal(data, &page) != nil {
			return nil, invalid
		}
		omitted = omitted || slices.Contains(page.Omitted, "services.status")
		byName := map[string]counts{}
		for _, v := range page.Services {
			if !slices.Contains(batch, v.Name) || byName[v.Name].Name != "" {
				return nil, invalid
			}
			byName[v.Name] = v
		}
		for _, name := range batch {
			v, ok := byName[name]
			if !ok || v.Running == nil || v.Desired == nil || v.Pending == nil {
				missing = append(missing, name)
				continue
			}
			result = append(result, v)
		}
	}
	summary := map[string]any{"cluster": b.Cluster, "services": result, "unknown": missing, "_permitTruncated": list.Truncated}
	if omitted {
		summary["_permitOmitted"] = []string{"services.status"}
	}
	return json.Marshal(summary)
}

func actionName(args []string) string {
	if len(args) > 1 && args[0] == "kubectl" {
		words, _, _ := kubeArgs(args)
		if len(words) > 0 && knownAction("kubectl "+words[0]) {
			return "kubectl " + words[0]
		}
		return "unknown"
	}
	if i := operationIndex(args); i >= 0 && i+2 <= len(args) {
		if key := args[i] + " " + args[i+1]; knownAction(key) {
			return key
		}
	}
	return "unknown"
}

func clientHelp(dir string, args []string, w io.Writer) error {
	// These environment hints only affect help. Clean shells get the full catalog.
	cluster := "*"
	hasScope := dir != "" && os.Getenv("PERMIT_SESSION") == dir
	if hasScope {
		if mode := os.Getenv("PERMIT_MODE"); mode == "redshift" || mode == "mysql" || mode == "kubectl" || mode == "git" {
			return policyError("Scoped session. Run permit " + mode + " help")
		}
		cluster = os.Getenv("PERMIT_ECS_CLUSTER")
		if cluster != "" && cluster != "*" && !simpleID.MatchString(cluster) {
			return errDenied
		}
	}
	reads := availableReads(cluster)
	if hasScope && os.Getenv("PERMIT_MODE") == "changes" {
		if cluster == "" {
			return policyError("No ECS scope. Use permit changes scope")
		}
		for key := range reads {
			if !changeAWSRead(key) {
				delete(reads, key)
			}
		}
	}
	if len(args) == 3 {
		key := args[0] + " " + args[1]
		op, ok := reads[key]
		if !ok {
			return errDenied
		}
		fmt.Fprintln(w, "aws "+syntax(key, op)+"\nSelected fields · "+op.fields)
		if strings.HasPrefix(key, "ecs ") && strings.Contains(op.options, "cluster") {
			fmt.Fprintln(w, "Use a cluster name or matching ARN.")
			if hasScope {
				fmt.Fprintln(w, "ECS scope · "+clusterLabel(cluster))
				if strings.HasPrefix(op.options, "cluster?") {
					fmt.Fprintln(w, "Omit --cluster to use the default cluster.")
				}
			} else {
				fmt.Fprintln(w, "Scope unavailable. A pinned session can require --cluster.")
			}
			if key == "ecs describe-services" {
				fmt.Fprintln(w, "Use 1–10 service names or matching cluster-qualified service ARNs.")
			}
		}
		return nil
	}
	var lines []string
	for key, op := range reads {
		if len(args) < 2 || strings.HasPrefix(key, args[0]+" ") {
			lines = append(lines, syntax(key, op))
		}
	}
	if len(lines) == 0 {
		return errDenied
	}
	slices.Sort(lines)
	fmt.Fprintln(w, "Permit metadata reads · one value per option except --services (1–10) · first page by default · --max-items 1..1000 where shown")
	fmt.Fprintln(w, "Local formatting · --query EXPRESSION · --output json|text · applied after filtering")
	fmt.Fprintln(w, strings.Join(lines, "\n"))
	return nil
}
