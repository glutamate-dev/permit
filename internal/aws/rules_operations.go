package aws

import "github.com/glutamate-dev/permit/internal/policy"

var operationsReads = []Operation{

	{
		Key: "logs describe-log-groups", Revision: 1, IAM: "logs:DescribeLogGroups",
		Options: []policy.Option{
			{Name: "log-group-name-prefix", Optional: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"logGroups.logGroupName"},
		Fields: []string{
			"logGroups.logGroupName", "logGroups.retentionInDays", "logGroups.storedBytes",
			"logGroups.creationTime",
		},
	},

	{
		Key: "cloudwatch describe-alarms", Revision: 1, IAM: "cloudwatch:DescribeAlarms",
		Options: []policy.Option{
			{Name: "alarm-name-prefix", Optional: true},
		},
		Names: []string{"MetricAlarms.AlarmName", "CompositeAlarms.AlarmName"},
		Fields: []string{
			"MetricAlarms.AlarmName", "MetricAlarms.StateValue", "MetricAlarms.Namespace",
			"MetricAlarms.MetricName", "MetricAlarms.ActionsEnabled", "CompositeAlarms.AlarmName",
			"CompositeAlarms.StateValue",
		},
	},

	{
		Key: "cloudwatch list-metrics", Revision: 1, IAM: "cloudwatch:ListMetrics",
		Options: []policy.Option{
			{Name: "namespace", Optional: true, Resource: true},
			{Name: "metric-name", Optional: true, Resource: true},
		},
		Names: []string{"Metrics.Namespace", "Metrics.MetricName"},
		Fields: []string{
			"Metrics.Namespace", "Metrics.MetricName",
		},
	},

	{
		Key: "events list-rules", Revision: 1, IAM: "events:ListRules",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Rules.Name"},
		Fields: []string{
			"Rules.Name", "Rules.State",
		},
	},

	{
		Key: "stepfunctions list-state-machines", Revision: 1, IAM: "states:ListStateMachines",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"stateMachines.name"},
		Fields: []string{
			"stateMachines.name", "stateMachines.type", "stateMachines.creationDate",
		},
	},

	{
		Key: "sns list-topics", Revision: 1, IAM: "sns:ListTopics",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Topics.TopicArn"},
		Fields: []string{
			"Topics.TopicArn",
		},
	},

	{
		Key: "sqs list-queues", Revision: 1, IAM: "sqs:ListQueues",
		Options: []policy.Option{
			{Name: "queue-name-prefix", Optional: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"QueueUrls"},
		Fields: []string{
			"QueueUrls",
		},
	},

	{
		Key: "iam list-roles", Revision: 1, IAM: "iam:ListRoles",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Roles.RoleName"},
		Fields: []string{
			"Roles.RoleName", "Roles.CreateDate", "Roles.MaxSessionDuration",
		},
	},

	{
		Key: "cloudformation list-stacks", Revision: 1, IAM: "cloudformation:ListStacks",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"StackSummaries.StackName"},
		Fields: []string{
			"StackSummaries.StackName", "StackSummaries.StackStatus", "StackSummaries.CreationTime",
			"StackSummaries.LastUpdatedTime", "StackSummaries.DeletionTime",
		},
	},

	{
		Key: "cloudformation list-stack-resources", Revision: 1, IAM: "cloudformation:ListStackResources",
		Options: []policy.Option{
			{Name: "stack-name", Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"StackResourceSummaries.LogicalResourceId"},
		Fields: []string{
			"StackResourceSummaries.LogicalResourceId", "StackResourceSummaries.ResourceType",
			"StackResourceSummaries.ResourceStatus", "StackResourceSummaries.LastUpdatedTimestamp",
		},
	},

	{
		Key: "acm list-certificates", Revision: 1, IAM: "acm:ListCertificates",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"CertificateSummaryList.CertificateArn"},
		Fields: []string{
			"CertificateSummaryList.CertificateArn", "CertificateSummaryList.Status",
			"CertificateSummaryList.InUse", "CertificateSummaryList.NotAfter",
		},
	},

	{
		Key: "kinesis list-streams", Revision: 1, IAM: "kinesis:ListStreams",
		Names: []string{"StreamNames", "StreamSummaries.StreamName"},
		Fields: []string{
			"StreamNames", "StreamSummaries.StreamName", "StreamSummaries.StreamStatus",
		},
	},
}
