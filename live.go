package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const mount = "/run/permit"
const ecsPrefix = "AmazonEC2ContainerServiceV20141113."

type scope struct {
	Profile, Account, Region, Cluster, Service string
	RoleID                                     string `json:",omitempty"` // Local broker only. Stable across assumed-role sessions.
}

var (
	profileName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$`)
	accountID   = regexp.MustCompile(`^[0-9]{12}$`)
	regionName  = regexp.MustCompile(`^[a-z]+-[a-z]+-[0-9]+$`)
)

func (s scope) validate() error {
	if s.RoleID != "" {
		return errors.New("role pinning requires the local broker")
	}
	if !profileName.MatchString(s.Profile) || !accountID.MatchString(s.Account) || !regionName.MatchString(s.Region) ||
		s.Cluster != "" && !simpleID.MatchString(s.Cluster) || s.Service != "" && !simpleID.MatchString(s.Service) {
		return errors.New("live mode requires --profile, --account and --region and valid optional ECS names")
	}
	if s.Service != "" && s.Cluster == "" {
		return errors.New("--service requires --cluster")
	}
	return nil
}

type identity struct{ Account, Arn, UserId string }
type inventory struct {
	Updated     time.Time
	Region      string
	Caller      identity
	ClusterArns []string
	Cluster     string
	ServiceArns []string
	View        *snapshot
}
type reader func(...string) ([]byte, error)

// The host constructs every command from operator input. Agent requests never
// cross the container boundary, even when the host profile permits writes.
func (s scope) collect(read reader) (inventory, error) {
	if err := s.validate(); err != nil {
		return inventory{}, err
	}
	v := inventory{Region: s.Region, Cluster: s.Cluster}
	get := func(dst any, args ...string) error {
		b, err := read(args...)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, dst)
	}
	if err := get(&v.Caller, "sts", "get-caller-identity"); err != nil {
		return inventory{}, err
	}
	if v.Caller.Account != s.Account {
		return inventory{}, errors.New("unexpected AWS account")
	}
	prefix := "arn:aws:ecs:" + s.Region + ":" + s.Account + ":"
	var clusters struct{ ClusterArns []string }
	if err := get(&clusters, "ecs", "list-clusters"); err != nil {
		return inventory{}, err
	}
	if clusters.ClusterArns == nil {
		return inventory{}, errors.New("invalid cluster list")
	}
	for _, arn := range clusters.ClusterArns {
		if !strings.HasPrefix(arn, prefix+"cluster/") {
			return inventory{}, errors.New("unexpected cluster account or region")
		}
	}
	v.ClusterArns = clusters.ClusterArns
	if s.Cluster != "" {
		if !slices.Contains(v.ClusterArns, prefix+"cluster/"+s.Cluster) {
			return inventory{}, errors.New("cluster outside inventory")
		}
		var services struct{ ServiceArns []string }
		if err := get(&services, "ecs", "list-services", "--cluster", s.Cluster); err != nil {
			return inventory{}, err
		}
		if services.ServiceArns == nil {
			return inventory{}, errors.New("invalid service list")
		}
		for _, arn := range services.ServiceArns {
			if !strings.HasPrefix(arn, prefix+"service/") {
				return inventory{}, errors.New("unexpected service account or region")
			}
		}
		v.ServiceArns = services.ServiceArns
	}
	if s.Service != "" {
		b, err := read("ecs", "describe-services", "--cluster", s.Cluster, "--services", s.Service)
		if err != nil {
			return inventory{}, err
		}
		view, err := project(b)
		var raw struct{ Services []struct{ ClusterArn string } }
		if err != nil || view.Cluster != s.Cluster || view.Service.Name != s.Service || json.Unmarshal(b, &raw) != nil || raw.Services[0].ClusterArn != prefix+"cluster/"+s.Cluster {
			return inventory{}, errors.New("unexpected service response")
		}
		v.View = &view
	}
	v.Updated = time.Now()
	return v, nil
}

func (s scope) refresh(ctx context.Context, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	v, err := s.collect(func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "aws", append([]string{"--profile", s.Profile, "--region", s.Region, "--no-cli-pager", "--output", "json"}, args...)...)
		cmd.Env = append(os.Environ(), "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_CLI_AUTO_PROMPT=off")
		b, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("AWS %s %s failed, check host login and permissions", args[0], args[1])
		}
		return b, nil
	})
	if err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "next")
	if err = os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	if err = os.Chmod(tmp, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "view"))
}

func (s scope) launch(path string, a, args []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	root, err := os.MkdirTemp(home, ".permit-")
	if err != nil {
		return err
	}
	dir := filepath.Join(root, "data")
	defer func() {
		for _, p := range []string{filepath.Join(dir, "next"), filepath.Join(dir, "view"), dir, root} {
			os.Remove(p)
		}
	}()
	if err = os.Mkdir(dir, 0755); err != nil {
		return err
	}
	if err = os.Chmod(dir, 0755); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err = s.refresh(ctx, dir); err != nil {
		return err
	}
	a = append(a, "--mount", "type=bind,src="+dir+",dst="+mount+",readonly", "-e", "PERMIT_LIVE=1", image)
	cmd := exec.Command(path, append(a, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err = cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); cancel() }()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-tick.C:
			if err = s.refresh(ctx, dir); err != nil {
				os.Remove(filepath.Join(dir, "view"))
				fmt.Fprintln(os.Stderr, "Permit refresh unavailable:", err)
			}
		}
	}
}

type liveHandler struct{ dir string }

func (h liveHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var v inventory
	data, err := os.ReadFile(filepath.Join(h.dir, "view"))
	if err != nil || json.Unmarshal(data, &v) != nil || time.Since(v.Updated) > 2*time.Minute {
		http.Error(w, "inventory unavailable", 503)
		return
	}
	if r.Method == "POST" && r.RequestURI == "/" {
		targets := r.Header.Values("X-Amz-Target")
		if slices.Equal(targets, []string{target}) && v.View != nil {
			v.View.ServeHTTP(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if len(targets) == 0 && r.ParseForm() == nil && len(r.PostForm) == 2 && slices.Equal(r.PostForm["Action"], []string{"GetCallerIdentity"}) && slices.Equal(r.PostForm["Version"], []string{"2011-06-15"}) {
			w.Header().Set("Content-Type", "text/xml")
			xml.NewEncoder(w).Encode(struct {
				XMLName xml.Name `xml:"https://sts.amazonaws.com/doc/2011-06-15/ GetCallerIdentityResponse"`
				Result  identity `xml:"GetCallerIdentityResult"`
			}{Result: v.Caller})
			return
		}
		b, e := io.ReadAll(r.Body)
		var fields map[string]string
		if e == nil && json.Unmarshal(b, &fields) == nil && fields != nil {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			if slices.Equal(targets, []string{ecsPrefix + "ListClusters"}) && len(fields) == 0 {
				json.NewEncoder(w).Encode(map[string]any{"clusterArns": v.ClusterArns})
				return
			}
			if slices.Equal(targets, []string{ecsPrefix + "ListServices"}) && v.Cluster != "" && len(fields) == 1 && fields["cluster"] == v.Cluster {
				json.NewEncoder(w).Encode(map[string]any{"serviceArns": v.ServiceArns})
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(403)
	io.WriteString(w, `{"__type":"AccessDeniedException","message":"Outside live scope"}`)
}
