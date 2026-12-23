package container

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLive(t *testing.T) {
	s := scope{Profile: "test", Account: "000000000000", Region: "eu-central-1", Cluster: "demo", Service: "api"}
	var calls []string
	read := func(args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		calls = append(calls, cmd)
		switch cmd {
		case "sts get-caller-identity":
			return []byte(`{"Account":"000000000000","Arn":"caller","UserId":"user"}`), nil
		case "ecs list-clusters":
			return []byte(`{"clusterArns":["arn:aws:ecs:eu-central-1:000000000000:cluster/demo"]}`), nil
		case "ecs list-services --cluster demo":
			return []byte(`{"serviceArns":[]}`), nil
		case "ecs describe-services --cluster demo --services api":
			return []byte(strings.Replace(serviceFixture, "cluster/demo", "arn:aws:ecs:eu-central-1:000000000000:cluster/demo", 1)), nil
		}
		t.Fatalf("unexpected call %s", cmd)
		return nil, nil
	}
	wrong := s
	wrong.Account = "111111111111"
	if _, err := wrong.collect(read); err == nil || len(calls) != 1 {
		t.Fatal("did not stop after STS")
	}
	wrong.Profile = "bad;echo"
	if _, err := wrong.collect(read); err == nil || len(calls) != 1 {
		t.Fatal("unsafe profile accepted")
	}
	v, err := s.collect(read)
	if err != nil || len(calls) != 5 {
		t.Fatal(err, calls)
	}
	h := liveHandler{t.TempDir()}
	write := func() {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(h.dir, "view"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	check := func(action, body string, want int) {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if action == "" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r.Header.Set("X-Amz-Target", ecsPrefix+action)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s got %d want %d", action, w.Code, want)
		}
	}
	check("", "Action=GetCallerIdentity&Version=2011-06-15", 200)
	check("", "Action=AssumeRole&Version=2011-06-15", 403)
	check("ListClusters", "{}", 200)
	check("ListServices", `{"cluster":"demo"}`, 200)
	check("ListServices", `{"cluster":"other"}`, 403)
	check("DescribeServices", `{"cluster":"demo","services":["api"]}`, 200)
	check("UpdateService", `{"cluster":"demo","services":["api"]}`, 403)
	v.Updated = time.Now().Add(-3 * time.Minute)
	write()
	check("ListClusters", "{}", 503)
}
