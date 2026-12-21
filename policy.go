package main

import (
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Each entry specifies the entire accepted argument grammar, followed by
// response leaf paths. Never forward a user-supplied command or query.
type operation struct {
	iam     string
	options string
	fields  string
}

var operations = map[string]operation{
	"sts get-caller-identity":                     {"sts:GetCallerIdentity", "", "Account"},
	"ecs list-clusters":                           {"ecs:ListClusters", "max-items?", "clusterArns"},
	"ecs describe-clusters":                       {"ecs:DescribeClusters", "clusters", "clusters.clusterArn clusters.clusterName clusters.status clusters.registeredContainerInstancesCount clusters.runningTasksCount clusters.pendingTasksCount clusters.activeServicesCount"},
	"ecs list-services":                           {"ecs:ListServices", "cluster", "serviceArns"},
	"ecs describe-services":                       {"ecs:DescribeServices", "cluster services", "services.serviceName services.status services.desiredCount services.runningCount services.pendingCount services.taskDefinition services.deployments.status services.deployments.rolloutState services.deployments.runningCount services.deployments.desiredCount services.deployments.pendingCount services.deployments.failedTasks failures.arn failures.reason"},
	"ecs list-tasks":                              {"ecs:ListTasks", "cluster service-name? desired-status? max-items?", "taskArns"},
	"ecs describe-tasks":                          {"ecs:DescribeTasks", "cluster tasks", "tasks.taskArn tasks.taskDefinitionArn tasks.lastStatus tasks.desiredStatus tasks.healthStatus tasks.cpu tasks.memory tasks.stopCode tasks.containers.name tasks.containers.lastStatus tasks.containers.exitCode tasks.containers.healthStatus failures.arn failures.reason"},
	"ecs list-container-instances":                {"ecs:ListContainerInstances", "cluster max-items?", "containerInstanceArns"},
	"ecs describe-container-instances":            {"ecs:DescribeContainerInstances", "cluster container-instances", "containerInstances.containerInstanceArn containerInstances.ec2InstanceId containerInstances.status containerInstances.agentConnected containerInstances.runningTasksCount containerInstances.pendingTasksCount"},
	"ecs list-task-definitions":                   {"ecs:ListTaskDefinitions", "family-prefix? max-items?", "taskDefinitionArns"},
	"ecs list-task-definition-families":           {"ecs:ListTaskDefinitionFamilies", "max-items?", "families"},
	"ecs describe-task-definition":                {"ecs:DescribeTaskDefinition", "task-definition", "taskDefinition.family taskDefinition.revision taskDefinition.status taskDefinition.cpu taskDefinition.memory taskDefinition.containerDefinitions.name taskDefinition.containerDefinitions.cpu taskDefinition.containerDefinitions.memory taskDefinition.containerDefinitions.essential"},
	"ecs describe-capacity-providers":             {"ecs:DescribeCapacityProviders", "", "capacityProviders.name capacityProviders.status capacityProviders.updateStatus"},
	"ec2 describe-instances":                      {"ec2:DescribeInstances", "instance-ids? max-items?", "Reservations.Instances.InstanceId Reservations.Instances.InstanceType Reservations.Instances.State.Name Reservations.Instances.Placement.AvailabilityZone Reservations.Instances.VpcId Reservations.Instances.SubnetId"},
	"ec2 describe-instance-status":                {"ec2:DescribeInstanceStatus", "instance-ids? max-items?", "InstanceStatuses.InstanceId InstanceStatuses.InstanceState.Name InstanceStatuses.SystemStatus.Status InstanceStatuses.InstanceStatus.Status"},
	"ec2 describe-vpcs":                           {"ec2:DescribeVpcs", "max-items?", "Vpcs.VpcId Vpcs.State Vpcs.IsDefault"},
	"ec2 describe-subnets":                        {"ec2:DescribeSubnets", "max-items?", "Subnets.SubnetId Subnets.VpcId Subnets.State Subnets.AvailabilityZone Subnets.AvailableIpAddressCount"},
	"ec2 describe-security-groups":                {"ec2:DescribeSecurityGroups", "max-items?", "SecurityGroups.GroupId SecurityGroups.GroupName SecurityGroups.VpcId"},
	"ec2 describe-volumes":                        {"ec2:DescribeVolumes", "max-items?", "Volumes.VolumeId Volumes.State Volumes.Size Volumes.VolumeType Volumes.Encrypted Volumes.AvailabilityZone"},
	"ec2 describe-nat-gateways":                   {"ec2:DescribeNatGateways", "max-items?", "NatGateways.NatGatewayId NatGateways.VpcId NatGateways.SubnetId NatGateways.State"},
	"ec2 describe-vpc-endpoints":                  {"ec2:DescribeVpcEndpoints", "max-items?", "VpcEndpoints.VpcEndpointId VpcEndpoints.VpcId VpcEndpoints.State VpcEndpoints.ServiceName"},
	"ec2 describe-availability-zones":             {"ec2:DescribeAvailabilityZones", "", "AvailabilityZones.ZoneName AvailabilityZones.State"},
	"autoscaling describe-auto-scaling-groups":    {"autoscaling:DescribeAutoScalingGroups", "auto-scaling-group-names? max-items?", "AutoScalingGroups.AutoScalingGroupName AutoScalingGroups.MinSize AutoScalingGroups.MaxSize AutoScalingGroups.DesiredCapacity AutoScalingGroups.Instances.InstanceId AutoScalingGroups.Instances.HealthStatus AutoScalingGroups.Instances.LifecycleState"},
	"autoscaling describe-auto-scaling-instances": {"autoscaling:DescribeAutoScalingInstances", "instance-ids? max-items?", "AutoScalingInstances.InstanceId AutoScalingInstances.AutoScalingGroupName AutoScalingInstances.HealthStatus AutoScalingInstances.LifecycleState"},
	"elbv2 describe-load-balancers":               {"elasticloadbalancing:DescribeLoadBalancers", "names? max-items?", "LoadBalancers.LoadBalancerName LoadBalancers.LoadBalancerArn LoadBalancers.State.Code LoadBalancers.Type LoadBalancers.VpcId"},
	"elbv2 describe-target-groups":                {"elasticloadbalancing:DescribeTargetGroups", "names? max-items?", "TargetGroups.TargetGroupName TargetGroups.TargetGroupArn TargetGroups.TargetType TargetGroups.Port TargetGroups.Protocol"},
	"elbv2 describe-target-health":                {"elasticloadbalancing:DescribeTargetHealth", "target-group-arn", "TargetHealthDescriptions.Target.Id TargetHealthDescriptions.Target.Port TargetHealthDescriptions.TargetHealth.State TargetHealthDescriptions.TargetHealth.Reason"},
	"ecr describe-repositories":                   {"ecr:DescribeRepositories", "repository-names? max-items?", "repositories.repositoryName repositories.createdAt repositories.imageTagMutability"},
	"ecr describe-images":                         {"ecr:DescribeImages", "repository-name max-items?", "imageDetails.imageDigest imageDetails.imageSizeInBytes imageDetails.imagePushedAt"},
	"rds describe-db-instances":                   {"rds:DescribeDBInstances", "db-instance-identifier? max-items?", "DBInstances.DBInstanceIdentifier DBInstances.DBInstanceStatus DBInstances.DBInstanceClass DBInstances.Engine DBInstances.EngineVersion DBInstances.MultiAZ DBInstances.StorageEncrypted DBInstances.AllocatedStorage"},
	"rds describe-db-clusters":                    {"rds:DescribeDBClusters", "db-cluster-identifier? max-items?", "DBClusters.DBClusterIdentifier DBClusters.Status DBClusters.Engine DBClusters.EngineVersion DBClusters.StorageEncrypted DBClusters.DBClusterMembers.DBInstanceIdentifier DBClusters.DBClusterMembers.IsClusterWriter"},
	"redshift describe-clusters":                  {"redshift:DescribeClusters", "cluster-identifier? max-items?", "Clusters.ClusterIdentifier Clusters.ClusterStatus Clusters.ClusterAvailabilityStatus Clusters.NodeType Clusters.NumberOfNodes Clusters.Encrypted"},
	"elasticache describe-cache-clusters":         {"elasticache:DescribeCacheClusters", "cache-cluster-id? max-items?", "CacheClusters.CacheClusterId CacheClusters.CacheClusterStatus CacheClusters.CacheNodeType CacheClusters.NumCacheNodes CacheClusters.Engine CacheClusters.EngineVersion"},
	"elasticache describe-replication-groups":     {"elasticache:DescribeReplicationGroups", "max-items?", "ReplicationGroups.ReplicationGroupId ReplicationGroups.Status ReplicationGroups.MemberClusters"},
	"dynamodb list-tables":                        {"dynamodb:ListTables", "max-items?", "TableNames"},
	"dynamodb describe-table":                     {"dynamodb:DescribeTable", "table-name", "Table.TableName Table.TableStatus Table.ItemCount Table.TableSizeBytes Table.DeletionProtectionEnabled"},
	"s3api list-buckets":                          {"s3:ListAllMyBuckets", "max-items?", "Buckets.Name Buckets.CreationDate Buckets.BucketRegion"},
	"efs describe-file-systems":                   {"elasticfilesystem:DescribeFileSystems", "max-items?", "FileSystems.FileSystemId FileSystems.LifeCycleState FileSystems.Encrypted FileSystems.SizeInBytes.Value"},
	"lambda list-functions":                       {"lambda:ListFunctions", "max-items?", "Functions.FunctionName Functions.Runtime Functions.MemorySize Functions.Timeout Functions.LastModified"},
	"lambda get-function-configuration":           {"lambda:GetFunctionConfiguration", "function-name", "FunctionName Runtime MemorySize Timeout LastModified State LastUpdateStatus"},
	"logs describe-log-groups":                    {"logs:DescribeLogGroups", "log-group-name-prefix? max-items?", "logGroups.logGroupName logGroups.retentionInDays logGroups.storedBytes logGroups.creationTime"},
	"cloudwatch describe-alarms":                  {"cloudwatch:DescribeAlarms", "alarm-name-prefix?", "MetricAlarms.AlarmName MetricAlarms.StateValue MetricAlarms.Namespace MetricAlarms.MetricName MetricAlarms.ActionsEnabled CompositeAlarms.AlarmName CompositeAlarms.StateValue"},
	"cloudwatch list-metrics":                     {"cloudwatch:ListMetrics", "namespace? metric-name?", "Metrics.Namespace Metrics.MetricName"},
	"events list-rules":                           {"events:ListRules", "max-items?", "Rules.Name Rules.State"},
	"stepfunctions list-state-machines":           {"states:ListStateMachines", "max-items?", "stateMachines.name stateMachines.type stateMachines.creationDate"},
	"servicediscovery list-services":              {"servicediscovery:ListServices", "max-items?", "Services.Id Services.Name Services.InstanceCount"},
	"servicediscovery list-namespaces":            {"servicediscovery:ListNamespaces", "max-items?", "Namespaces.Id Namespaces.Name Namespaces.Type Namespaces.ServiceCount"},
	"sns list-topics":                             {"sns:ListTopics", "max-items?", "Topics.TopicArn"},
	"sqs list-queues":                             {"sqs:ListQueues", "queue-name-prefix? max-items?", "QueueUrls"},
	"iam list-roles":                              {"iam:ListRoles", "max-items?", "Roles.RoleName Roles.CreateDate Roles.MaxSessionDuration"},
	"route53 list-hosted-zones":                   {"route53:ListHostedZones", "max-items?", "HostedZones.Id HostedZones.Name HostedZones.ResourceRecordSetCount HostedZones.Config.PrivateZone"},
	"cloudfront list-distributions":               {"cloudfront:ListDistributions", "max-items?", "DistributionList.Items.Id DistributionList.Items.Status DistributionList.Items.Enabled DistributionList.Items.LastModifiedTime"},
	"ec2 describe-regions":                        {"ec2:DescribeRegions", "", "Regions.RegionName Regions.OptInStatus"},
	"ec2 describe-internet-gateways":              {"ec2:DescribeInternetGateways", "max-items?", "InternetGateways.InternetGatewayId InternetGateways.Attachments.VpcId InternetGateways.Attachments.State"},
	"ec2 describe-route-tables":                   {"ec2:DescribeRouteTables", "max-items?", "RouteTables.RouteTableId RouteTables.VpcId RouteTables.Associations.SubnetId RouteTables.Associations.Main RouteTables.Routes.State RouteTables.Routes.GatewayId RouteTables.Routes.NatGatewayId"},
	"ec2 describe-network-interfaces":             {"ec2:DescribeNetworkInterfaces", "max-items?", "NetworkInterfaces.NetworkInterfaceId NetworkInterfaces.InterfaceType NetworkInterfaces.Status NetworkInterfaces.SubnetId NetworkInterfaces.VpcId NetworkInterfaces.Attachment.InstanceId NetworkInterfaces.Groups.GroupId"},
	"ec2 describe-vpc-peering-connections":        {"ec2:DescribeVpcPeeringConnections", "max-items?", "VpcPeeringConnections.VpcPeeringConnectionId VpcPeeringConnections.Status.Code VpcPeeringConnections.RequesterVpcInfo.VpcId VpcPeeringConnections.AccepterVpcInfo.VpcId"},
	"ec2 describe-launch-templates":               {"ec2:DescribeLaunchTemplates", "max-items?", "LaunchTemplates.LaunchTemplateId LaunchTemplates.LaunchTemplateName LaunchTemplates.DefaultVersionNumber LaunchTemplates.LatestVersionNumber"},
	"eks list-clusters":                           {"eks:ListClusters", "max-items?", "clusters"},
	"eks describe-cluster":                        {"eks:DescribeCluster", "name", "cluster.name cluster.status cluster.version cluster.platformVersion cluster.resourcesVpcConfig.vpcId cluster.resourcesVpcConfig.subnetIds cluster.resourcesVpcConfig.endpointPublicAccess cluster.resourcesVpcConfig.endpointPrivateAccess"},
	"eks list-nodegroups":                         {"eks:ListNodegroups", "cluster-name max-items?", "nodegroups"},
	"eks describe-nodegroup":                      {"eks:DescribeNodegroup", "cluster-name nodegroup-name", "nodegroup.nodegroupName nodegroup.clusterName nodegroup.version nodegroup.status nodegroup.capacityType nodegroup.instanceTypes nodegroup.scalingConfig.minSize nodegroup.scalingConfig.maxSize nodegroup.scalingConfig.desiredSize"},
	"cloudformation list-stacks":                  {"cloudformation:ListStacks", "max-items?", "StackSummaries.StackName StackSummaries.StackStatus StackSummaries.CreationTime StackSummaries.LastUpdatedTime StackSummaries.DeletionTime"},
	"cloudformation list-stack-resources":         {"cloudformation:ListStackResources", "stack-name max-items?", "StackResourceSummaries.LogicalResourceId StackResourceSummaries.ResourceType StackResourceSummaries.ResourceStatus StackResourceSummaries.LastUpdatedTimestamp"},
	"acm list-certificates":                       {"acm:ListCertificates", "max-items?", "CertificateSummaryList.CertificateArn CertificateSummaryList.Status CertificateSummaryList.InUse CertificateSummaryList.NotAfter"},
	"kinesis list-streams":                        {"kinesis:ListStreams", "", "StreamNames StreamSummaries.StreamName StreamSummaries.StreamStatus"},
	"opensearch list-domain-names":                {"es:ListDomainNames", "", "DomainNames.DomainName DomainNames.EngineType"},
	"backup list-backup-vaults":                   {"backup:ListBackupVaults", "max-items?", "BackupVaultList.BackupVaultName BackupVaultList.NumberOfRecoveryPoints BackupVaultList.Locked"},
	"apprunner list-services":                     {"apprunner:ListServices", "", "ServiceSummaryList.ServiceName ServiceSummaryList.Status ServiceSummaryList.CreatedAt"},
	"batch describe-compute-environments":         {"batch:DescribeComputeEnvironments", "max-items?", "computeEnvironments.computeEnvironmentName computeEnvironments.state computeEnvironments.status computeEnvironments.type"},
	"batch describe-job-queues":                   {"batch:DescribeJobQueues", "max-items?", "jobQueues.jobQueueName jobQueues.status jobQueues.state jobQueues.priority"},
	"elb describe-load-balancers":                 {"elasticloadbalancing:DescribeLoadBalancers", "max-items?", "LoadBalancerDescriptions.LoadBalancerName LoadBalancerDescriptions.VPCId LoadBalancerDescriptions.Scheme LoadBalancerDescriptions.Instances.InstanceId"},
}

func syntax(key string, op operation) string {
	line := key
	for _, opt := range strings.Fields(op.options) {
		name, optional := strings.CutSuffix(opt, "?")
		arg := "--" + name + " VALUE"
		if optional {
			arg = "[" + arg + "]"
		}
		line += " " + arg
	}
	return line
}

const summaryKey = "ecs service-status"

// Shared by the terminal and CLI help. The broker still
// validates every request independently of what the client advertises.
func availableReads(cluster string, offline bool) map[string]operation {
	reads := make(map[string]operation, len(operations)+1)
	for key, op := range operations {
		if offline {
			switch key {
			case "sts get-caller-identity", "ecs list-clusters", "ecs list-services", "ecs describe-services":
				op.options = strings.TrimSuffix(op.options, "max-items?")
			default:
				continue
			}
		}
		opts := strings.Fields(op.options)
		if cluster == "" && (slices.Contains(opts, "cluster") || slices.Contains(opts, "clusters")) {
			continue
		}
		reads[key] = op
	}
	if cluster != "" {
		reads[summaryKey] = operation{iam: "ECS · Permit summary", options: "cluster", fields: "services.serviceName services.status services.runningCount services.desiredCount services.pendingCount unknown _permitTruncated _permitOmitted"}
	}
	return reads
}

var (
	namePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
	simpleID    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,254}$`)
	metadata    = regexp.MustCompile(`^[A-Za-z0-9_./:+@=-]{1,1000}$`)
	errDenied   = errors.New("Permit denied this operation or option. Run permit aws help for supported reads")
)

func (s scope) value(key, v string) (string, bool) {
	switch key {
	case "max-items":
		n, err := strconv.Atoi(v)
		return v, err == nil && n >= 1 && n <= 1000 && v == strconv.Itoa(n)
	case "cluster", "clusters":
		if s.Cluster == "*" {
			return v, simpleID.MatchString(v)
		}
		return s.Cluster, s.Cluster != "" && v == s.Cluster
	case "services", "service-name":
		return v, simpleID.MatchString(v)
	case "tasks", "container-instances":
		// AWS list operations return long ARNs. Only accept this account and cluster.
		resource := "task"
		if key == "container-instances" {
			resource = "container-instance"
		}
		v = strings.TrimPrefix(v, "arn:aws:ecs:"+s.Region+":"+s.Account+":"+resource+"/"+s.Cluster+"/")
		return v, simpleID.MatchString(v)
	case "task-definition":
		v = strings.TrimPrefix(v, "arn:aws:ecs:"+s.Region+":"+s.Account+":task-definition/")
		return v, regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,254}(:[0-9]+)?$`).MatchString(v)
	case "target-group-arn":
		id, ok := strings.CutPrefix(v, "arn:aws:elasticloadbalancing:"+s.Region+":"+s.Account+":targetgroup/")
		return v, ok && regexp.MustCompile(`^[a-zA-Z0-9-]+/[0-9a-f]{16}$`).MatchString(id)
	case "desired-status":
		return v, v == "RUNNING" || v == "STOPPED" || v == "PENDING"
	case "namespace", "repository-name", "repository-names", "log-group-name-prefix":
		return v, regexp.MustCompile(`^/?[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}$`).MatchString(v) && !strings.Contains(v, "..") && !strings.Contains(v, "//")
	default:
		return v, namePattern.MatchString(v)
	}
}

func (s scope) command(args []string) ([]string, error) {
	if len(args) < 2 || len(args) > 16 {
		return nil, errDenied
	}
	// Accept the supported global options on either side of the operation.
	// Parse them together to reject duplicates across both positions.
	prefix := 0
	for prefix < len(args) && strings.HasPrefix(args[prefix], "--") {
		switch args[prefix] {
		case "--no-cli-pager":
			prefix++
		case "--region", "--output":
			prefix += 2
		default:
			return nil, errDenied
		}
	}
	if prefix+2 > len(args) {
		return nil, errDenied
	}
	if prefix > 0 {
		args = append(append([]string{}, args[prefix:]...), args[:prefix]...)
	}
	key := args[0] + " " + args[1]
	op, ok := operations[key]
	if !ok {
		return nil, errDenied
	}
	opts := map[string]string{}
	for i := 2; i < len(args); i++ {
		k, ok := strings.CutPrefix(args[i], "--")
		if !ok || opts[k] != "" {
			return nil, errDenied
		}
		if k == "no-cli-pager" {
			opts[k] = "yes"
			continue
		}
		i++
		if i == len(args) || args[i] == "" {
			return nil, errDenied
		}
		opts[k] = args[i]
	}
	delete(opts, "no-cli-pager")
	if opts["output"] == "json" {
		delete(opts, "output")
	}
	if opts["region"] == s.Region {
		delete(opts, "region")
	}
	// Bind task ARNs to the requested cluster even in an all-clusters session.
	if s.Cluster == "*" && simpleID.MatchString(opts["cluster"]) {
		s.Cluster = opts["cluster"]
	}
	cmd := strings.Fields(key)
	for _, spec := range strings.Fields(op.options) {
		k, optional := strings.CutSuffix(spec, "?")
		if optional && opts[k] == "" {
			continue
		}
		v, ok := s.value(k, opts[k])
		if !ok {
			return nil, errDenied
		}
		cmd = append(cmd, "--"+k, v)
		delete(opts, k)
	}
	if len(opts) > 0 {
		return nil, errDenied
	}
	return cmd, nil
}

type fieldSet map[string]fieldSet

// A leaf admits only metadata scalars, never an unexpected map or free text.
// Record the catalog path of each rejected value, never the value itself.
func (f fieldSet) filter(v any, path string, omitted map[string]bool) any {
	leaf := len(f) == 0
	switch val := v.(type) {
	case nil:
		return nil
	case []any:
		result := make([]any, 0, len(val))
		for _, item := range val {
			if x := f.filter(item, path, omitted); x != nil {
				result = append(result, x)
			}
		}
		return result
	case map[string]any:
		if leaf {
			break
		}
		result := map[string]any{}
		for k, sub := range f {
			if x := sub.filter(val[k], strings.TrimPrefix(path+"."+k, "."), omitted); x != nil {
				result[k] = x
			}
		}
		return result
	case string:
		if val == "" {
			return nil
		}
		if leaf && metadata.MatchString(val) {
			return val
		}
	case float64, bool:
		if leaf {
			return val
		}
	}
	omitted[path] = true
	return nil
}

func (op operation) project(data []byte) ([]byte, error) {
	var raw map[string]any
	if json.Unmarshal(data, &raw) != nil || raw == nil {
		return nil, errors.New("invalid AWS response")
	}
	fields := fieldSet{}
	for _, path := range strings.Fields(op.fields) {
		node := fields
		for _, k := range strings.Split(path, ".") {
			if node[k] == nil {
				node[k] = fieldSet{}
			}
			node = node[k]
		}
	}
	omitted := map[string]bool{}
	result := fields.filter(raw, "", omitted).(map[string]any)
	if len(omitted) > 0 {
		result["_permitOmitted"] = slices.Sorted(maps.Keys(omitted))
	}
	for _, k := range []string{"NextToken", "nextToken", "ContinuationToken", "NextContinuationToken", "Marker", "NextMarker", "LastEvaluatedTableName", "IsTruncated", "HasMoreStreams", "NextPageToken", "nextPageToken"} {
		if x := raw[k]; x != nil && x != "" && x != false {
			result["_permitTruncated"] = true
		}
	}
	if dist, ok := raw["DistributionList"].(map[string]any); ok && dist["IsTruncated"] == true {
		result["_permitTruncated"] = true
	}
	if len(result) == 0 {
		return nil, errors.New("no recognized metadata in AWS response")
	}
	return json.Marshal(result)
}
