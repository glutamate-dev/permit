package aws

import "github.com/glutamate-dev/permit/internal/policy"

var networkReads = []Operation{

	{
		Key: "elbv2 describe-load-balancers", Revision: 1, IAM: "elasticloadbalancing:DescribeLoadBalancers",
		Options: []policy.Option{
			{Name: "names", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"LoadBalancers.LoadBalancerName"},
		Fields: []string{
			"LoadBalancers.LoadBalancerName", "LoadBalancers.LoadBalancerArn",
			"LoadBalancers.State.Code", "LoadBalancers.Type", "LoadBalancers.VpcId",
		},
	},

	{
		Key: "elbv2 describe-target-groups", Revision: 1, IAM: "elasticloadbalancing:DescribeTargetGroups",
		Options: []policy.Option{
			{Name: "names", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"TargetGroups.TargetGroupName"},
		Fields: []string{
			"TargetGroups.TargetGroupName", "TargetGroups.TargetGroupArn",
			"TargetGroups.TargetType", "TargetGroups.Port", "TargetGroups.Protocol",
		},
	},

	{
		Key: "elbv2 describe-target-health", Revision: 1, IAM: "elasticloadbalancing:DescribeTargetHealth",
		Options: []policy.Option{
			{Name: "target-group-arn", Resource: true, Limit: "one target group in this account and region"},
		},
		Names: []string{"TargetHealthDescriptions.Target.Id"},
		Fields: []string{
			"TargetHealthDescriptions.Target.Id", "TargetHealthDescriptions.Target.Port",
			"TargetHealthDescriptions.TargetHealth.State",
			"TargetHealthDescriptions.TargetHealth.Reason",
		},
	},

	{
		Key: "servicediscovery list-services", Revision: 1, IAM: "servicediscovery:ListServices",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Services.Name"},
		Fields: []string{
			"Services.Id", "Services.Name", "Services.InstanceCount",
		},
	},

	{
		Key: "servicediscovery list-namespaces", Revision: 1, IAM: "servicediscovery:ListNamespaces",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Namespaces.Name"},
		Fields: []string{
			"Namespaces.Id", "Namespaces.Name", "Namespaces.Type", "Namespaces.ServiceCount",
		},
	},

	{
		Key: "route53 list-hosted-zones", Revision: 1, IAM: "route53:ListHostedZones",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"HostedZones.Name"},
		Fields: []string{
			"HostedZones.Id", "HostedZones.Name", "HostedZones.ResourceRecordSetCount",
			"HostedZones.Config.PrivateZone",
		},
	},

	{
		Key: "cloudfront list-distributions", Revision: 1, IAM: "cloudfront:ListDistributions",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"DistributionList.Items.Id"},
		Fields: []string{
			"DistributionList.Items.Id", "DistributionList.Items.Status",
			"DistributionList.Items.Enabled", "DistributionList.Items.LastModifiedTime",
		},
	},

	{
		Key: "elb describe-load-balancers", Revision: 1, IAM: "elasticloadbalancing:DescribeLoadBalancers",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"LoadBalancerDescriptions.LoadBalancerName"},
		Fields: []string{
			"LoadBalancerDescriptions.LoadBalancerName", "LoadBalancerDescriptions.VPCId",
			"LoadBalancerDescriptions.Scheme", "LoadBalancerDescriptions.Instances.InstanceId",
		},
	},
}
