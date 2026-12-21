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
const demo = `{"services":[{"clusterArn":"cluster/demo","serviceName":"api","status":"ACTIVE","desiredCount":4,"runningCount":1,"pendingCount":3,"deployments":[{"status":"PRIMARY","runningCount":0,"rolloutState":"FAILED"}]}]}`
const usage = `permit run [--online] [--snapshot FILE] claude|codex|sh [args...]
permit shell-init [--online]
Default is offline with a demo snapshot. --online allows unrestricted container networking.`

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
	if len(args) == 0 || json.Unmarshal([]byte(os.Getenv("PERMIT_VIEW")), &s) != nil {
		return errors.New("missing command or snapshot")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	server := http.Server{Handler: s, ReadTimeout: 5 * time.Second}
	go server.Serve(l)
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "AWS_ENDPOINT_URL=http://"+l.Addr().String(), "AWS_DEFAULT_REGION=eu-central-1", "AWS_ACCESS_KEY_ID=fixture", "AWS_SECRET_ACCESS_KEY=fixture", "AWS_EC2_METADATA_DISABLED=true", "AWS_PAGER=")
	fmt.Fprintf(os.Stderr, "Snapshot only. Try aws ecs describe-services --cluster %s --services %s\n", s.Cluster, s.Service.Name)
	return cmd.Run()
}

func containerArgs(s snapshot, online, tty bool, args []string) ([]string, error) {
	if len(args) == 0 || !slices.Contains([]string{"claude", "codex", "sh"}, args[0]) {
		return nil, errors.New(usage)
	}
	view, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	a := []string{"run", "--rm", "-i", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=1000:1000", "--pull=never"}
	if tty {
		a = append(a, "-t")
	}
	if !online {
		a = append(a, "--network=none")
	}
	return append(append(a, "-e", "PERMIT_VIEW="+string(view), image), args...), nil
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "--help" {
		fmt.Println(usage)
		return nil
	}
	if args[0] == "_inside" {
		return inside(args[1:])
	}
	f := flag.NewFlagSet("permit", flag.ContinueOnError)
	online := f.Bool("online", false, "allow unrestricted networking")
	file := f.String("snapshot", "", "one trusted ECS DescribeServices response")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if args[0] == "shell-init" && *file == "" && f.NArg() == 0 {
		path, err := os.Executable()
		if err != nil {
			return err
		}
		opt := ""
		if *online {
			opt = " --online"
		}
		for _, name := range []string{"claude", "codex"} {
			fmt.Printf("%s() { command '%s' run%s %s \"$@\"; }\n", name, strings.ReplaceAll(path, "'", "'\\''"), opt, name)
		}
		return nil
	}
	if args[0] != "run" {
		return errors.New(usage)
	}
	data := []byte(demo)
	if *file != "" {
		var err error
		data, err = os.ReadFile(*file)
		if err != nil {
			return err
		}
	}
	s, err := project(data)
	if err != nil {
		return err
	}
	terminal := exec.Command("stty", "-g")
	terminal.Stdin = os.Stdin
	a, err := containerArgs(s, *online, terminal.Run() == nil, f.Args())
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
	return syscall.Exec(path, append([]string{"docker"}, a...), os.Environ())
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
