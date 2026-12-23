package kubectl

import (
	"context"
	"reflect"

	"github.com/glutamate-dev/permit/internal/kube"
	"github.com/glutamate-dev/permit/internal/settings"
)

type Session struct {
	Grant     kube.Grant
	Home      string
	Protected []string
	Read      func(context.Context, string) ([]byte, error)
	Patch     func(context.Context, string, []byte) ([]byte, error)
}

func (k *Session) Current() bool {
	current, err := settings.LoadKube(k.Home, k.Grant.Name)
	return err == nil && reflect.DeepEqual(k.Grant, current)
}
