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
	read reader
}

func (b broker) execute(args []string) ([]byte, error) {
	if b.Cluster != "" && slices.Equal(args, []string{"ecs", "service-status", "--cluster", b.Cluster}) {
		return b.serviceStatus()
	}
	cmd, err := b.command(args)
	if err != nil {
		return nil, err
	}
	return b.checkedRead(cmd)
}

// cmd must be constructed by the broker after validation.
func (b broker) checkedRead(cmd []string) ([]byte, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	data, err := b.read("sts", "get-caller-identity")
	if err != nil {
		return nil, err
	}
	var id identity
	if json.Unmarshal(data, &id) != nil || id.Account != b.Account {
		return nil, errors.New("Permit stopped: unexpected AWS account or invalid STS response")
	}
	if cmd[0] != "sts" {
		data, err = b.read(cmd...)
		if err != nil {
			return nil, err
		}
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

func (s scope) hostReader(ctx context.Context, home, cli string) reader {
	return func(args ...string) ([]byte, error) {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		fixed := []string{"--profile", s.Profile, "--region", s.Region, "--no-cli-pager", "--no-paginate", "--output", "json", "--color", "off"}
		if args[0] == "ecs" && args[1] == "list-services" {
			// ECS defaults to ten names. Bound automatic pagination and keep
			// continuation tokens out of client input and output.
			fixed = slices.DeleteFunc(fixed, func(arg string) bool { return arg == "--no-paginate" })
			args = append(args, "--page-size", "100", "--max-items", "100")
		}
		cmd := exec.CommandContext(c, cli, append(fixed, args...)...)
		cmd.Dir = home
		cmd.Env = []string{"HOME=" + home, "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
			"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_CLI_AUTO_PROMPT=off", "AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=2", "AWS_PAGER=", "LC_ALL=en_US.UTF-8"}
		var out limitedOutput
		cmd.Stdout = &out
		cmd.WaitDelay = time.Second
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("AWS %s %s failed. Check host login, permissions, timeout or response size", args[0], args[1])
		}
		return out.buf.Bytes(), nil
	}
}

func demoRead(args ...string) ([]byte, error) {
	const prefix = "arn:aws:ecs:eu-central-1:000000000000:"
	switch strings.Join(args, " ") {
	case "sts get-caller-identity":
		return []byte(`{"Account":"000000000000"}`), nil
	case "ecs list-clusters":
		return []byte(`{"clusterArns":["` + prefix + `cluster/demo"]}`), nil
	case "ecs list-services --cluster demo":
		return []byte(`{"serviceArns":["` + prefix + `service/demo/api"]}`), nil
	case "ecs describe-services --cluster demo --services api":
		return []byte(demo), nil
	}
	return nil, errors.New("no offline fixture for this read")
}

// File transport works with network-disabled agent sandboxes. Requests are
// published by rename in a private, per-launch directory outside the checkout.
// The broker never follows a client-provided path or overwrites existing data.
type request struct {
	Args []string
	Sent time.Time
}
type reply struct {
	Data  json.RawMessage
	Error string
}

var requestName = regexp.MustCompile(`^request-[0-9]+\.json$`)
var unavailable = errors.New("Permit session unavailable. Start a fresh permit local session")

func (b broker) serve(ctx context.Context, dir *os.Root, log io.Writer) {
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
					b.process(dir, e.Name(), log)
				}
			}
		}
	}
}

func (b broker) process(dir *os.Root, name string, log io.Writer) {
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
		data, err := b.execute(req.Args)
		if err != nil {
			res.Error = err.Error()
		} else {
			res = reply{Data: data}
		}
		action := "unknown"
		if len(req.Args) >= 2 {
			key := req.Args[0] + " " + req.Args[1]
			if _, ok := operations[key]; ok || key == "ecs service-status" {
				action = key
			}
		}
		status := "ok"
		if err != nil {
			status = "denied or failed"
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

func client(dir string, args []string, w io.Writer) error {
	if len(args) == 0 || len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		fmt.Fprintln(w, "Permit metadata reads · JSON only · one value per option · first page only")
		fmt.Fprintln(w, catalog())
		fmt.Fprintln(w, "Permit summary · ecs service-status --cluster VALUE (up to 100 services)")
		return nil
	}
	if !filepath.IsAbs(dir) {
		return unavailable
	}
	data, err := json.Marshal(request{args, time.Now()})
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
	deadline := time.Now().Add(90 * time.Second)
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
		if res.Error != "" {
			return errors.New(res.Error)
		}
		var buf bytes.Buffer
		if json.Indent(&buf, res.Data, "", "  ") != nil {
			return unavailable
		}
		_, err = fmt.Fprintln(w, buf.String())
		return err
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
	}
	invalid := errors.New("unexpected ECS inventory response")
	if json.Unmarshal(data, &list) != nil || list.ARNs == nil || len(list.ARNs) > 100 {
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
	for batch := range slices.Chunk(names, 10) {
		cmd := append([]string{"ecs", "describe-services", "--cluster", b.Cluster, "--services"}, batch...)
		data, err = b.checkedRead(cmd)
		if err != nil {
			return nil, err
		}
		var page struct{ Services []counts }
		if json.Unmarshal(data, &page) != nil {
			return nil, invalid
		}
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
	return json.Marshal(map[string]any{"cluster": b.Cluster, "services": result, "unknown": missing, "_permitTruncated": list.Truncated})
}
