package testfixture

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/glutamate-dev/permit/internal/kube"
)

func Kube(home string) kube.Grant {
	return kube.Grant{Name: "web", Created: time.Now().UTC(), Context: "dev", Namespace: "shop", Logs: true, ConfigFiles: []string{filepath.Join(home, ".kube", "config")}, Fingerprint: strings.Repeat("a", 64)}
}

const Pod = `{"kind":"Pod","apiVersion":"v1","metadata":{"name":"api-1","namespace":"shop","annotations":{"debug":"private"}},"spec":{"containers":[{"name":"web","image":"private","env":[{"value":"private"}]}]},"status":{"phase":"Running","hostIP":"private","containerStatuses":[{"name":"web","ready":true,"restartCount":2,"imageID":"private"}],"conditions":[{"type":"Ready","status":"True","message":"private"}]}}`
