package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const serviceFixture = `{"services":[{"clusterArn":"cluster/demo","serviceName":"api","status":"ACTIVE","desiredCount":4,"runningCount":1,"pendingCount":3,"deployments":[{"status":"PRIMARY","runningCount":0,"rolloutState":"FAILED"}]}]}`

func fixtureRead(args ...string) ([]byte, error) {
	const prefix = "arn:aws:ecs:eu-central-1:000000000000:"
	switch strings.Join(args, " ") {
	case "sts get-caller-identity":
		return []byte(`{"Account":"000000000000"}`), nil
	case "ecs list-clusters":
		return []byte(`{"clusterArns":["` + prefix + `cluster/demo"]}`), nil
	case "ecs list-services --cluster demo":
		return []byte(`{"serviceArns":["` + prefix + `service/demo/api"]}`), nil
	case "ecs describe-services --cluster demo --services api":
		return []byte(serviceFixture), nil
	}
	return nil, errors.New("unexpected fixture request")
}

func TestProjection(t *testing.T) {
	data := strings.Replace(serviceFixture, `"serviceName"`, `"events":[{"message":"private"}],"serviceName"`, 1)
	s, err := project([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "private") || s.Cluster != "demo" || s.Service.Name != "api" {
		t.Fatal(string(b))
	}
	for _, bad := range []string{"{}", `{"services":[{},{}]}`, strings.Replace(serviceFixture, "{", `{"failures":[{}],`, 1), strings.Replace(serviceFixture, "api", "bad name", 1)} {
		if _, err := project([]byte(bad)); err == nil {
			t.Error("accepted invalid snapshot")
		}
	}
}

func TestScope(t *testing.T) {
	s, err := project([]byte(serviceFixture))
	if err != nil {
		t.Fatal(err)
	}
	const good = `{"cluster":"demo","services":["api"]}`
	for _, tc := range []struct {
		action, body string
		want         int
	}{
		{target, good, 200},
		{target, strings.Replace(good, "api", "other", 1), 403},
		{target, strings.Replace(good, "demo", "other", 1), 403},
		{target, `{"cluster":"demo","services":["api","other"]}`, 403},
		{target, strings.Replace(good, "{", `{"include":["TAGS"],`, 1), 403},
		{target, good + strings.Repeat(" ", 4096), 403},
		{"AmazonEC2ContainerServiceV20141113.UpdateService", good, 403},
	} {
		req := httptest.NewRequest("POST", "/", strings.NewReader(tc.body))
		req.Header.Set("X-Amz-Target", tc.action)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s got %d want %d", tc.action, w.Code, tc.want)
		}
	}
}

func TestLaunch(t *testing.T) {
	args := []string{"codex", "exec", "one argument; $HOME"}
	a, err := containerArgs(false, false, args)
	if err != nil || !slices.Contains(a, "--network=none") {
		t.Fatal(a, err)
	}
	for _, v := range a {
		if strings.HasPrefix(v, "--mount") || strings.HasPrefix(v, "-v") || strings.HasPrefix(v, "AWS_") {
			t.Fatal(v)
		}
	}
	if _, err := containerArgs(false, false, []string{"--privileged"}); err == nil {
		t.Fatal("unexpected command accepted")
	}
}
