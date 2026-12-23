package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const image = "permit-local:dev"
const target = "AmazonEC2ContainerServiceV20141113.DescribeServices"
const containerUsage = `permit run [--online] --snapshot FILE claude|codex|sh [args...]
permit run [--online] --profile NAME --account ID --region REGION [--cluster NAME [--service NAME]] claude|codex|sh [args...]
permit shell-init [--online] --profile NAME --account ID --region REGION [--cluster NAME [--service NAME]]
Container networking is disabled by default. --online allows unrestricted networking.`
const usage = consoleUsage + "\n" + localUsage + "\n" + observeUsage + "\n" + containerUsage

type deployment struct {
	Status  string `json:"status"`
	Running int    `json:"runningCount"`
	State   string `json:"rolloutState,omitempty"`
}
type service struct {
	Name        string       `json:"serviceName"`
	Status      string       `json:"status"`
	Desired     *int         `json:"desiredCount"`
	Running     *int         `json:"runningCount"`
	Pending     *int         `json:"pendingCount"`
	Deployments []deployment `json:"deployments"`
}
type snapshot struct {
	Cluster string
	Service service
}

func project(data []byte) (snapshot, error) {
	var raw struct {
		Services []struct {
			service
			ARN string `json:"clusterArn"`
		}
		Failures []json.RawMessage
	}
	if err := json.Unmarshal(data, &raw); err != nil || len(raw.Services) != 1 || len(raw.Failures) != 0 {
		return snapshot{}, errors.New("expected one successful ECS DescribeServices response")
	}
	s := raw.Services[0]
	cluster := filepath.Base(s.ARN)
	valid := regexp.MustCompile("^[a-zA-Z0-9_-]{1,255}$")
	if !valid.MatchString(cluster) || !valid.MatchString(s.Name) || s.Desired == nil || s.Running == nil || s.Pending == nil {
		return snapshot{}, errors.New("invalid cluster, service or counts")
	}
	return snapshot{cluster, s.service}, nil
}

func (s snapshot) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	var body map[string]json.RawMessage
	var cluster string
	var names []string
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || r.Method != "POST" || r.RequestURI != "/" || !slices.Equal(r.Header.Values("X-Amz-Target"), []string{target}) ||
		json.Unmarshal(data, &body) != nil || len(body) != 2 || json.Unmarshal(body["cluster"], &cluster) != nil || cluster != s.Cluster ||
		json.Unmarshal(body["services"], &names) != nil || !slices.Equal(names, []string{s.Service.Name}) {
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"__type":"AccessDeniedException","message":"Outside snapshot scope"}`)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"services": []service{s.Service}, "failures": []string{}})
}

func inside(args []string) error {
	var s snapshot
	var handler http.Handler
	region := "eu-central-1"
	if len(args) == 0 {
		return errors.New("missing command")
	}
	if os.Getenv("PERMIT_LIVE") == "1" {
		var v inventory
		data, err := os.ReadFile(mount + "/view")
		if err != nil || json.Unmarshal(data, &v) != nil {
			return errors.New("missing live inventory")
		}
		region = v.Region
		handler = liveHandler{mount}
		fmt.Fprintln(os.Stderr, "Read-only inventory refreshed every minute. Try aws ecs list-clusters")
	} else {
		if json.Unmarshal([]byte(os.Getenv("PERMIT_VIEW")), &s) != nil {
			return errors.New("missing snapshot")
		}
		handler = s
		fmt.Fprintf(os.Stderr, "Snapshot only. Try aws ecs describe-services --cluster %s --services %s\n", s.Cluster, s.Service.Name)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	server := http.Server{Handler: handler, ReadTimeout: 5 * time.Second}
	go server.Serve(l)
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "AWS_ENDPOINT_URL=http://"+l.Addr().String(), "AWS_DEFAULT_REGION="+region, "AWS_ACCESS_KEY_ID=fixture", "AWS_SECRET_ACCESS_KEY=fixture", "AWS_EC2_METADATA_DISABLED=true", "AWS_PAGER=")
	return cmd.Run()
}

func containerArgs(online, tty bool, args []string) ([]string, error) {
	if len(args) == 0 || !slices.Contains([]string{"claude", "codex", "sh"}, args[0]) {
		return nil, errors.New(usage)
	}
	a := []string{"run", "--rm", "-i", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=1000:1000", "--pull=never"}
	if tty {
		a = append(a, "-t")
	}
	if !online {
		a = append(a, "--network=none")
	}
	return a, nil
}

func run(args []string) error {
	if len(args) == 0 && interactive() && clientDir() == "" {
		args = []string{"console"}
	}
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Println(usage)
		return nil
	}
	switch args[0] {
	case "changes":
		return changesCommand(args[1:], os.Stdin, os.Stdout)
	case "kubectl":
		return kubeCommand(args[1:], os.Stdout)
	case "git":
		return gitCommand(args[1:], os.Stdout)
	case "redshift", "mysql":
		return databaseKind(args[0]).command(args[1:], os.Stdin, os.Stdout)
	case "codex", "claude", "sh":
		return local(args)
	case "status":
		return status(args[1:], os.Stdout)
	case "explain":
		return explain(args[1:], os.Stdout)
	case "setup", "console", "inspect", "doctor":
		return workspaceCommand(args, os.Stdout)
	case "policy":
		if len(args) != 3 || args[1] != "--region" {
			return errors.New("usage: permit policy --region NAME")
		}
		return writePolicy(os.Stdout, args[2])
	}
	if args[0] == "local" {
		return local(args[1:])
	}
	if args[0] == "aws" {
		return client(clientDir(), args[1:], os.Stdout)
	}
	if args[0] == "observe" {
		return observe(args[1:], os.Stdout)
	}
	if args[0] == "shell-init" && len(args) >= 2 && args[1] == "--local" {
		if len(args) != 2 {
			return errors.New("usage: permit shell-init --local")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		return localShellInit(os.Stdout, exe)
	}
	if args[0] == "_inside" {
		return inside(args[1:])
	}
	if args[0] != "run" && args[0] != "shell-init" {
		return errors.New(usage)
	}
	f := flag.NewFlagSet("permit", flag.ContinueOnError)
	online := f.Bool("online", false, "allow unrestricted networking")
	file := f.String("snapshot", "", "one trusted ECS DescribeServices response")
	var live scope
	f.StringVar(&live.Profile, "profile", "", "explicit host AWS CLI profile")
	f.StringVar(&live.Account, "account", "", "expected account ID")
	f.StringVar(&live.Region, "region", "", "AWS region")
	f.StringVar(&live.Cluster, "cluster", "", "list services in this ECS cluster")
	f.StringVar(&live.Service, "service", "", "describe this ECS service")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if *file != "" && live != (scope{}) {
		return errors.New("cannot combine a snapshot with live AWS")
	}
	if *file == "" && live == (scope{}) {
		return errors.New(containerUsage)
	}
	if *file == "" {
		if err := live.validate(); err != nil {
			return err
		}
	}
	if args[0] == "shell-init" {
		if *file != "" || f.NArg() != 0 {
			return errors.New(containerUsage)
		}
		path, err := os.Executable()
		if err != nil {
			return err
		}
		opt := ""
		if *online {
			opt = " --online"
		}
		opt += " --profile " + live.Profile + " --account " + live.Account + " --region " + live.Region
		if live.Cluster != "" {
			opt += " --cluster " + live.Cluster
		}
		if live.Service != "" {
			opt += " --service " + live.Service
		}
		for _, name := range []string{"claude", "codex"} {
			fmt.Printf("%s() { command '%s' run%s %s \"$@\"; }\n", name, strings.ReplaceAll(path, "'", "'\\''"), opt, name)
		}
		return nil
	}
	terminal := exec.Command("stty", "-g")
	terminal.Stdin = os.Stdin
	a, err := containerArgs(*online, terminal.Run() == nil, f.Args())
	if err != nil {
		return err
	}
	path, err := exec.LookPath("docker")
	if err != nil {
		return err
	}
	if *online {
		fmt.Fprintln(os.Stderr, "Permit: unrestricted network enabled. Use only approved data.")
	}
	if *file == "" {
		return live.launch(path, a, f.Args())
	}
	data, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	s, err := project(data)
	if err != nil {
		return err
	}
	view, err := json.Marshal(s)
	if err != nil {
		return err
	}
	a = append(append(a, "-e", "PERMIT_VIEW="+string(view), image), f.Args()...)
	return syscall.Exec(path, append([]string{"docker"}, a...), os.Environ())
}

func main() {
	args := os.Args[1:]
	if alias := filepath.Base(os.Args[0]); alias == "aws" || alias == "kubectl" || alias == "git" {
		args = append([]string{alias}, args...)
	}
	if err := run(args); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		if _, reported := err.(explainedError); !reported {
			fmt.Fprintln(os.Stderr, err)
		}
		switch requestCode(err) {
		case "usage":
			os.Exit(2)
		case "scope", "policy":
			os.Exit(3)
		}
		os.Exit(1)
	}
}
