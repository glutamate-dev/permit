package access

import (
	"github.com/glutamate-dev/permit/internal/aws"
	"github.com/glutamate-dev/permit/internal/kube"
)

func ActionName(args []string) string {
	if len(args) > 0 && args[0] == "aws" {
		args = args[1:]
	}
	if len(args) > 1 && args[0] == "kubectl" {
		words, _, _ := kube.Args(args)
		if len(words) > 0 && knownAction("kubectl "+words[0]) {
			return "kubectl " + words[0]
		}
		return "unknown"
	}
	if i := aws.OperationIndex(args); i >= 0 && i+2 <= len(args) {
		if key := args[i] + " " + args[i+1]; knownAction(key) {
			return key
		}
	}
	return "unknown"
}

func knownAction(key string) bool {
	switch key {
	case "changes propose", "changes status", "changes scope", "changes review", "changes approve", "changes reject", "changes rollback":
		return true
	case "kubectl scope", "kubectl get", "kubectl logs", "kubectl describe", "kubectl patch",
		"kubectl exec", "kubectl apply", "kubectl delete",
		"git scope", "git fetch", "git push",
		"mysql query", "mysql scope", "redshift query", "redshift scope":
		return true
	}
	return aws.KnownAction(key)
}
