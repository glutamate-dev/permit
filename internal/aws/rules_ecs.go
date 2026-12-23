package aws

import "github.com/glutamate-dev/permit/internal/policy"

var ecsReads = []Operation{

	{
		Key: "sts get-caller-identity", Revision: 1, IAM: "sts:GetCallerIdentity",
		Fields: []string{
			"Account",
		},
	},

	{
		Key: "ecs list-clusters", Revision: 1, IAM: "ecs:ListClusters",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"clusterArns"},
		Fields: []string{
			"clusterArns",
		},
	},

	{
		Key: "ecs describe-clusters", Revision: 1, IAM: "ecs:DescribeClusters",
		Options: []policy.Option{
			{Name: "clusters", Resource: true, Limit: "one session cluster"},
		},
		Names: []string{"clusters.clusterName"},
		Fields: []string{
			"clusters.clusterArn", "clusters.clusterName", "clusters.status",
			"clusters.registeredContainerInstancesCount", "clusters.runningTasksCount",
			"clusters.pendingTasksCount", "clusters.activeServicesCount",
		},
	},

	{
		Key: "ecs list-services", Revision: 1, IAM: "ecs:ListServices",
		Options: []policy.Option{
			{Name: "cluster", Resource: true, Limit: "session cluster"},
		},
		Names: []string{"serviceArns"},
		Fields: []string{
			"serviceArns",
		},
	},

	{
		Key: "ecs describe-services", Revision: 1, IAM: "ecs:DescribeServices",
		Options: []policy.Option{
			{Name: "cluster", Resource: true, Limit: "session cluster"},
			{Name: "services", Resource: true, Limit: "1..10 names or scoped ARNs"},
		},
		Names: []string{"services.serviceName"},
		Fields: []string{
			"services.serviceName", "services.status", "services.desiredCount",
			"services.runningCount", "services.pendingCount", "services.taskDefinition",
			"services.deployments.status", "services.deployments.rolloutState",
			"services.deployments.runningCount", "services.deployments.desiredCount",
			"services.deployments.pendingCount", "services.deployments.failedTasks", "failures.arn",
			"failures.reason",
		},
	},

	{
		Key: "ecs list-tasks", Revision: 1, IAM: "ecs:ListTasks",
		Options: []policy.Option{
			{Name: "cluster", Resource: true, Limit: "session cluster"},
			{Name: "service-name", Optional: true, Resource: true},
			{Name: "desired-status", Optional: true, Limit: "RUNNING, STOPPED or PENDING"},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"taskArns"},
		Fields: []string{
			"taskArns",
		},
	},

	{
		Key: "ecs describe-tasks", Revision: 1, IAM: "ecs:DescribeTasks",
		Options: []policy.Option{
			{Name: "cluster", Resource: true, Limit: "session cluster"},
			{Name: "tasks", Resource: true},
		},
		Names: []string{"tasks.taskArn"},
		Fields: []string{
			"tasks.taskArn", "tasks.taskDefinitionArn", "tasks.lastStatus", "tasks.desiredStatus",
			"tasks.healthStatus", "tasks.cpu", "tasks.memory", "tasks.stopCode",
			"tasks.containers.name", "tasks.containers.lastStatus", "tasks.containers.exitCode",
			"tasks.containers.healthStatus", "failures.arn", "failures.reason",
		},
	},

	{
		Key: "ecs list-container-instances", Revision: 1, IAM: "ecs:ListContainerInstances",
		Options: []policy.Option{
			{Name: "cluster", Resource: true, Limit: "session cluster"},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"containerInstanceArns"},
		Fields: []string{
			"containerInstanceArns",
		},
	},

	{
		Key: "ecs describe-container-instances", Revision: 1, IAM: "ecs:DescribeContainerInstances",
		Options: []policy.Option{
			{Name: "cluster", Resource: true, Limit: "session cluster"},
			{Name: "container-instances", Resource: true},
		},
		Names: []string{"containerInstances.containerInstanceArn"},
		Fields: []string{
			"containerInstances.containerInstanceArn", "containerInstances.ec2InstanceId",
			"containerInstances.status", "containerInstances.agentConnected",
			"containerInstances.runningTasksCount", "containerInstances.pendingTasksCount",
		},
	},

	{
		Key: "ecs list-task-definitions", Revision: 1, IAM: "ecs:ListTaskDefinitions",
		Options: []policy.Option{
			{Name: "family-prefix", Optional: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"taskDefinitionArns"},
		Fields: []string{
			"taskDefinitionArns",
		},
	},

	{
		Key: "ecs list-task-definition-families", Revision: 1, IAM: "ecs:ListTaskDefinitionFamilies",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"families"},
		Fields: []string{
			"families",
		},
	},

	{
		Key: "ecs describe-task-definition", Revision: 1, IAM: "ecs:DescribeTaskDefinition",
		Options: []policy.Option{
			{Name: "task-definition", Resource: true},
		},
		Names: []string{"taskDefinition.family"},
		Fields: []string{
			"taskDefinition.family", "taskDefinition.revision", "taskDefinition.status",
			"taskDefinition.cpu", "taskDefinition.memory",
			"taskDefinition.containerDefinitions.name", "taskDefinition.containerDefinitions.cpu",
			"taskDefinition.containerDefinitions.memory",
			"taskDefinition.containerDefinitions.essential",
		},
	},

	{
		Key: "ecs describe-capacity-providers", Revision: 1, IAM: "ecs:DescribeCapacityProviders",
		Names: []string{"capacityProviders.name"},
		Fields: []string{
			"capacityProviders.name", "capacityProviders.status", "capacityProviders.updateStatus",
		},
	},
}
