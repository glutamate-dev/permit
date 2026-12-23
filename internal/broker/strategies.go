package broker

import (
	"context"
	"errors"
	"strconv"

	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/aws/ecs"
	"github.com/glutamate-dev/permit/internal/broker/internal/awscli"
	"github.com/glutamate-dev/permit/internal/broker/internal/kubectl"
	"github.com/glutamate-dev/permit/internal/changes"
	"github.com/glutamate-dev/permit/internal/kube/deployment"
)

func (b AWS) ecs() ecs.Target {
	return ecs.Target{
		Scope: b.Scope,
		VerifyIdentity: func() (aws.Role, error) {
			r, err := b.verifyIdentity()
			if errors.Is(err, awscli.ErrRoleChanged) {
				return r, changes.ErrDrift
			}
			return r, err
		},
		Describe: func(name string) ([]byte, error) {
			return b.call("ecs", "describe-services", "--cluster", b.Cluster, "--services", name)
		},
		Task: func(arn string) ([]byte, error) {
			return b.call("ecs", "describe-task-definition", "--task-definition", arn)
		},
		Update: func(u ecs.Update) ([]byte, error) {
			args := []string{"ecs", "update-service", "--cluster", u.Cluster, "--service", u.Service}
			if u.Count != nil {
				args = append(args, "--desired-count", strconv.Itoa(*u.Count))
			}
			if u.Task != "" {
				args = append(args, "--task-definition", u.Task)
			}
			if u.Restart {
				args = append(args, "--force-new-deployment")
			}
			return b.call(args...)
		},
	}
}

func deploymentTarget(k *kubectl.Session) deployment.Target {
	return deployment.Target{
		Namespace: k.Grant.Namespace,
		Current:   k.Current,
		Get: func(ctx context.Context, name string) ([]byte, error) {
			return k.Read(ctx, "/apis/apps/v1/namespaces/"+k.Grant.Namespace+"/deployments/"+name)
		},
		Patch: k.Patch,
	}
}
