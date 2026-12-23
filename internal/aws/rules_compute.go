package aws

import "github.com/glutamate-dev/permit/internal/policy"

var computeReads = []Operation{

	{
		Key: "ec2 describe-instances", Revision: 1, IAM: "ec2:DescribeInstances",
		Options: []policy.Option{
			{Name: "instance-ids", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Reservations.Instances.InstanceId"},
		Fields: []string{
			"Reservations.Instances.InstanceId", "Reservations.Instances.InstanceType",
			"Reservations.Instances.State.Name",
			"Reservations.Instances.Placement.AvailabilityZone", "Reservations.Instances.VpcId",
			"Reservations.Instances.SubnetId",
		},
	},

	{
		Key: "ec2 describe-instance-status", Revision: 1, IAM: "ec2:DescribeInstanceStatus",
		Options: []policy.Option{
			{Name: "instance-ids", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"InstanceStatuses.InstanceId"},
		Fields: []string{
			"InstanceStatuses.InstanceId", "InstanceStatuses.InstanceState.Name",
			"InstanceStatuses.SystemStatus.Status", "InstanceStatuses.InstanceStatus.Status",
		},
	},

	{
		Key: "ec2 describe-vpcs", Revision: 1, IAM: "ec2:DescribeVpcs",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Vpcs.VpcId"},
		Fields: []string{
			"Vpcs.VpcId", "Vpcs.State", "Vpcs.IsDefault",
		},
	},

	{
		Key: "ec2 describe-subnets", Revision: 1, IAM: "ec2:DescribeSubnets",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Subnets.SubnetId"},
		Fields: []string{
			"Subnets.SubnetId", "Subnets.VpcId", "Subnets.State", "Subnets.AvailabilityZone",
			"Subnets.AvailableIpAddressCount",
		},
	},

	{
		Key: "ec2 describe-security-groups", Revision: 1, IAM: "ec2:DescribeSecurityGroups",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"SecurityGroups.GroupId"},
		Fields: []string{
			"SecurityGroups.GroupId", "SecurityGroups.GroupName", "SecurityGroups.VpcId",
		},
	},

	{
		Key: "ec2 describe-volumes", Revision: 1, IAM: "ec2:DescribeVolumes",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Volumes.VolumeId"},
		Fields: []string{
			"Volumes.VolumeId", "Volumes.State", "Volumes.Size", "Volumes.VolumeType",
			"Volumes.Encrypted", "Volumes.AvailabilityZone",
		},
	},

	{
		Key: "ec2 describe-nat-gateways", Revision: 1, IAM: "ec2:DescribeNatGateways",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"NatGateways.NatGatewayId"},
		Fields: []string{
			"NatGateways.NatGatewayId", "NatGateways.VpcId", "NatGateways.SubnetId",
			"NatGateways.State",
		},
	},

	{
		Key: "ec2 describe-vpc-endpoints", Revision: 1, IAM: "ec2:DescribeVpcEndpoints",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"VpcEndpoints.VpcEndpointId"},
		Fields: []string{
			"VpcEndpoints.VpcEndpointId", "VpcEndpoints.VpcId", "VpcEndpoints.State",
			"VpcEndpoints.ServiceName",
		},
	},

	{
		Key: "ec2 describe-availability-zones", Revision: 1, IAM: "ec2:DescribeAvailabilityZones",
		Names: []string{"AvailabilityZones.ZoneName"},
		Fields: []string{
			"AvailabilityZones.ZoneName", "AvailabilityZones.State",
		},
	},

	{
		Key: "autoscaling describe-auto-scaling-groups", Revision: 1, IAM: "autoscaling:DescribeAutoScalingGroups",
		Options: []policy.Option{
			{Name: "auto-scaling-group-names", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"AutoScalingGroups.AutoScalingGroupName"},
		Fields: []string{
			"AutoScalingGroups.AutoScalingGroupName", "AutoScalingGroups.MinSize",
			"AutoScalingGroups.MaxSize", "AutoScalingGroups.DesiredCapacity",
			"AutoScalingGroups.Instances.InstanceId", "AutoScalingGroups.Instances.HealthStatus",
			"AutoScalingGroups.Instances.LifecycleState",
		},
	},

	{
		Key: "autoscaling describe-auto-scaling-instances", Revision: 1, IAM: "autoscaling:DescribeAutoScalingInstances",
		Options: []policy.Option{
			{Name: "instance-ids", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"AutoScalingInstances.InstanceId"},
		Fields: []string{
			"AutoScalingInstances.InstanceId", "AutoScalingInstances.AutoScalingGroupName",
			"AutoScalingInstances.HealthStatus", "AutoScalingInstances.LifecycleState",
		},
	},

	{
		Key: "lambda list-functions", Revision: 1, IAM: "lambda:ListFunctions",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Functions.FunctionName"},
		Fields: []string{
			"Functions.FunctionName", "Functions.Runtime", "Functions.MemorySize",
			"Functions.Timeout", "Functions.LastModified",
		},
	},

	{
		Key: "lambda get-function-configuration", Revision: 1, IAM: "lambda:GetFunctionConfiguration",
		Options: []policy.Option{
			{Name: "function-name", Resource: true},
		},
		Names: []string{"FunctionName"},
		Fields: []string{
			"FunctionName", "Runtime", "MemorySize", "Timeout", "LastModified", "State",
			"LastUpdateStatus",
		},
	},

	{
		Key: "ec2 describe-regions", Revision: 1, IAM: "ec2:DescribeRegions",
		Names: []string{"Regions.RegionName"},
		Fields: []string{
			"Regions.RegionName", "Regions.OptInStatus",
		},
	},

	{
		Key: "ec2 describe-internet-gateways", Revision: 1, IAM: "ec2:DescribeInternetGateways",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"InternetGateways.InternetGatewayId"},
		Fields: []string{
			"InternetGateways.InternetGatewayId", "InternetGateways.Attachments.VpcId",
			"InternetGateways.Attachments.State",
		},
	},

	{
		Key: "ec2 describe-route-tables", Revision: 1, IAM: "ec2:DescribeRouteTables",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"RouteTables.RouteTableId"},
		Fields: []string{
			"RouteTables.RouteTableId", "RouteTables.VpcId", "RouteTables.Associations.SubnetId",
			"RouteTables.Associations.Main", "RouteTables.Routes.State",
			"RouteTables.Routes.GatewayId", "RouteTables.Routes.NatGatewayId",
		},
	},

	{
		Key: "ec2 describe-network-interfaces", Revision: 1, IAM: "ec2:DescribeNetworkInterfaces",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"NetworkInterfaces.NetworkInterfaceId"},
		Fields: []string{
			"NetworkInterfaces.NetworkInterfaceId", "NetworkInterfaces.InterfaceType",
			"NetworkInterfaces.Status", "NetworkInterfaces.SubnetId", "NetworkInterfaces.VpcId",
			"NetworkInterfaces.Attachment.InstanceId", "NetworkInterfaces.Groups.GroupId",
		},
	},

	{
		Key: "ec2 describe-vpc-peering-connections", Revision: 1, IAM: "ec2:DescribeVpcPeeringConnections",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"VpcPeeringConnections.VpcPeeringConnectionId"},
		Fields: []string{
			"VpcPeeringConnections.VpcPeeringConnectionId", "VpcPeeringConnections.Status.Code",
			"VpcPeeringConnections.RequesterVpcInfo.VpcId",
			"VpcPeeringConnections.AccepterVpcInfo.VpcId",
		},
	},

	{
		Key: "ec2 describe-launch-templates", Revision: 1, IAM: "ec2:DescribeLaunchTemplates",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"LaunchTemplates.LaunchTemplateId"},
		Fields: []string{
			"LaunchTemplates.LaunchTemplateId", "LaunchTemplates.LaunchTemplateName",
			"LaunchTemplates.DefaultVersionNumber", "LaunchTemplates.LatestVersionNumber",
		},
	},

	{
		Key: "eks list-clusters", Revision: 1, IAM: "eks:ListClusters",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"clusters"},
		Fields: []string{
			"clusters",
		},
	},

	{
		Key: "eks describe-cluster", Revision: 1, IAM: "eks:DescribeCluster",
		Options: []policy.Option{
			{Name: "name", Resource: true},
		},
		Names: []string{"cluster.name"},
		Fields: []string{
			"cluster.name", "cluster.status", "cluster.version", "cluster.platformVersion",
			"cluster.resourcesVpcConfig.vpcId", "cluster.resourcesVpcConfig.subnetIds",
			"cluster.resourcesVpcConfig.endpointPublicAccess",
			"cluster.resourcesVpcConfig.endpointPrivateAccess",
		},
	},

	{
		Key: "eks list-nodegroups", Revision: 1, IAM: "eks:ListNodegroups",
		Options: []policy.Option{
			{Name: "cluster-name", Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"nodegroups"},
		Fields: []string{
			"nodegroups",
		},
	},

	{
		Key: "eks describe-nodegroup", Revision: 1, IAM: "eks:DescribeNodegroup",
		Options: []policy.Option{
			{Name: "cluster-name", Resource: true},
			{Name: "nodegroup-name", Resource: true},
		},
		Names: []string{"nodegroup.nodegroupName"},
		Fields: []string{
			"nodegroup.nodegroupName", "nodegroup.clusterName", "nodegroup.version",
			"nodegroup.status", "nodegroup.capacityType", "nodegroup.instanceTypes",
			"nodegroup.scalingConfig.minSize", "nodegroup.scalingConfig.maxSize",
			"nodegroup.scalingConfig.desiredSize",
		},
	},

	{
		Key: "apprunner list-services", Revision: 1, IAM: "apprunner:ListServices",
		Names: []string{"ServiceSummaryList.ServiceName"},
		Fields: []string{
			"ServiceSummaryList.ServiceName", "ServiceSummaryList.Status",
			"ServiceSummaryList.CreatedAt",
		},
	},

	{
		Key: "batch describe-compute-environments", Revision: 1, IAM: "batch:DescribeComputeEnvironments",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"computeEnvironments.computeEnvironmentName"},
		Fields: []string{
			"computeEnvironments.computeEnvironmentName", "computeEnvironments.state",
			"computeEnvironments.status", "computeEnvironments.type",
		},
	},

	{
		Key: "batch describe-job-queues", Revision: 1, IAM: "batch:DescribeJobQueues",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"jobQueues.jobQueueName"},
		Fields: []string{
			"jobQueues.jobQueueName", "jobQueues.status", "jobQueues.state", "jobQueues.priority",
		},
	},
}
