package main

import (
	"encoding/json"
	"errors"

	"regexp"
	"sort"
	"strings"
)

// Each entry specifies the entire accepted argument grammar, followed by
// response leaf paths. Never forward a user-supplied command or query.
type operation struct {
	options string
	fields  string
}

var operations = map[string]operation{
	"sts get-caller-identity":                     {"", "Account"},
	"ecs list-clusters":                           {"", "clusterArns"},
	"ecs describe-clusters":                       {"clusters", "clusters.clusterArn clusters.clusterName clusters.status clusters.registeredContainerInstancesCount clusters.runningTasksCount clusters.pendingTasksCount clusters.activeServicesCount"},
	"ecs list-services":                           {"cluster", "serviceArns"},
	"ecs describe-services":                       {"cluster services", "services.serviceName services.status services.desiredCount services.runningCount services.pendingCount services.taskDefinition services.deployments.status services.deployments.rolloutState services.deployments.runningCount services.deployments.desiredCount services.deployments.pendingCount services.deployments.failedTasks failures.arn failures.reason"},
	"ecs list-tasks":                              {"cluster service-name? desired-status?", "taskArns"},
	"ecs describe-tasks":                          {"cluster tasks", "tasks.taskArn tasks.taskDefinitionArn tasks.lastStatus tasks.desiredStatus tasks.healthStatus tasks.cpu tasks.memory tasks.stopCode tasks.containers.name tasks.containers.lastStatus tasks.containers.exitCode tasks.containers.healthStatus failures.arn failures.reason"},
	"ecs list-container-instances":                {"cluster", "containerInstanceArns"},
	"ecs describe-container-instances":            {"cluster container-instances", "containerInstances.containerInstanceArn containerInstances.ec2InstanceId containerInstances.status containerInstances.agentConnected containerInstances.runningTasksCount containerInstances.pendingTasksCount"},
	"ecs list-task-definitions":                   {"family-prefix?", "taskDefinitionArns"},
	"ecs list-task-definition-families":           {"", "families"},
	"ecs describe-task-definition":                {"task-definition", "taskDefinition.family taskDefinition.revision taskDefinition.status taskDefinition.cpu taskDefinition.memory taskDefinition.containerDefinitions.name taskDefinition.containerDefinitions.cpu taskDefinition.containerDefinitions.memory taskDefinition.containerDefinitions.essential"},
	"ecs describe-capacity-providers":             {"", "capacityProviders.name capacityProviders.status capacityProviders.updateStatus"},
	"ec2 describe-instances":                      {"instance-ids?", "Reservations.Instances.InstanceId Reservations.Instances.InstanceType Reservations.Instances.State.Name Reservations.Instances.Placement.AvailabilityZone Reservations.Instances.VpcId Reservations.Instances.SubnetId"},
	"ec2 describe-instance-status":                {"instance-ids?", "InstanceStatuses.InstanceId InstanceStatuses.InstanceState.Name InstanceStatuses.SystemStatus.Status InstanceStatuses.InstanceStatus.Status"},
	"ec2 describe-vpcs":                           {"", "Vpcs.VpcId Vpcs.State Vpcs.IsDefault"},
	"ec2 describe-subnets":                        {"", "Subnets.SubnetId Subnets.VpcId Subnets.State Subnets.AvailabilityZone Subnets.AvailableIpAddressCount"},
	"ec2 describe-security-groups":                {"", "SecurityGroups.GroupId SecurityGroups.GroupName SecurityGroups.VpcId"},
	"ec2 describe-volumes":                        {"", "Volumes.VolumeId Volumes.State Volumes.Size Volumes.VolumeType Volumes.Encrypted Volumes.AvailabilityZone"},
	"ec2 describe-nat-gateways":                   {"", "NatGateways.NatGatewayId NatGateways.VpcId NatGateways.SubnetId NatGateways.State"},
	"ec2 describe-vpc-endpoints":                  {"", "VpcEndpoints.VpcEndpointId VpcEndpoints.VpcId VpcEndpoints.State VpcEndpoints.ServiceName"},
	"ec2 describe-availability-zones":             {"", "AvailabilityZones.ZoneName AvailabilityZones.State"},
	"autoscaling describe-auto-scaling-groups":    {"auto-scaling-group-names?", "AutoScalingGroups.AutoScalingGroupName AutoScalingGroups.MinSize AutoScalingGroups.MaxSize AutoScalingGroups.DesiredCapacity AutoScalingGroups.Instances.InstanceId AutoScalingGroups.Instances.HealthStatus AutoScalingGroups.Instances.LifecycleState"},
	"autoscaling describe-auto-scaling-instances": {"instance-ids?", "AutoScalingInstances.InstanceId AutoScalingInstances.AutoScalingGroupName AutoScalingInstances.HealthStatus AutoScalingInstances.LifecycleState"},
	"elbv2 describe-load-balancers":               {"names?", "LoadBalancers.LoadBalancerName LoadBalancers.LoadBalancerArn LoadBalancers.State.Code LoadBalancers.Type LoadBalancers.VpcId"},
	"elbv2 describe-target-groups":                {"names?", "TargetGroups.TargetGroupName TargetGroups.TargetGroupArn TargetGroups.TargetType TargetGroups.Port TargetGroups.Protocol"},
	"elbv2 describe-target-health":                {"target-group-arn", "TargetHealthDescriptions.Target.Id TargetHealthDescriptions.Target.Port TargetHealthDescriptions.TargetHealth.State TargetHealthDescriptions.TargetHealth.Reason"},
	"ecr describe-repositories":                   {"repository-names?", "repositories.repositoryName repositories.createdAt repositories.imageTagMutability"},
	"ecr describe-images":                         {"repository-name", "imageDetails.imageDigest imageDetails.imageSizeInBytes imageDetails.imagePushedAt"},
	"rds describe-db-instances":                   {"db-instance-identifier?", "DBInstances.DBInstanceIdentifier DBInstances.DBInstanceStatus DBInstances.DBInstanceClass DBInstances.Engine DBInstances.EngineVersion DBInstances.MultiAZ DBInstances.StorageEncrypted DBInstances.AllocatedStorage"},
	"rds describe-db-clusters":                    {"db-cluster-identifier?", "DBClusters.DBClusterIdentifier DBClusters.Status DBClusters.Engine DBClusters.EngineVersion DBClusters.StorageEncrypted DBClusters.DBClusterMembers.DBInstanceIdentifier DBClusters.DBClusterMembers.IsClusterWriter"},
	"redshift describe-clusters":                  {"cluster-identifier?", "Clusters.ClusterIdentifier Clusters.ClusterStatus Clusters.ClusterAvailabilityStatus Clusters.NodeType Clusters.NumberOfNodes Clusters.Encrypted"},
	"elasticache describe-cache-clusters":         {"cache-cluster-id?", "CacheClusters.CacheClusterId CacheClusters.CacheClusterStatus CacheClusters.CacheNodeType CacheClusters.NumCacheNodes CacheClusters.Engine CacheClusters.EngineVersion"},
	"elasticache describe-replication-groups":     {"", "ReplicationGroups.ReplicationGroupId ReplicationGroups.Status ReplicationGroups.MemberClusters"},
	"dynamodb list-tables":                        {"", "TableNames"},
	"dynamodb describe-table":                     {"table-name", "Table.TableName Table.TableStatus Table.ItemCount Table.TableSizeBytes Table.DeletionProtectionEnabled"},
	"s3api list-buckets":                          {"", "Buckets.Name Buckets.CreationDate Buckets.BucketRegion"},
	"efs describe-file-systems":                   {"", "FileSystems.FileSystemId FileSystems.LifeCycleState FileSystems.Encrypted FileSystems.SizeInBytes.Value"},
	"lambda list-functions":                       {"", "Functions.FunctionName Functions.Runtime Functions.MemorySize Functions.Timeout Functions.LastModified"},
	"lambda get-function-configuration":           {"function-name", "FunctionName Runtime MemorySize Timeout LastModified State LastUpdateStatus"},
	"logs describe-log-groups":                    {"log-group-name-prefix?", "logGroups.logGroupName logGroups.retentionInDays logGroups.storedBytes logGroups.creationTime"},
	"cloudwatch describe-alarms":                  {"alarm-name-prefix?", "MetricAlarms.AlarmName MetricAlarms.StateValue MetricAlarms.Namespace MetricAlarms.MetricName MetricAlarms.ActionsEnabled CompositeAlarms.AlarmName CompositeAlarms.StateValue"},
	"cloudwatch list-metrics":                     {"namespace? metric-name?", "Metrics.Namespace Metrics.MetricName"},
	"events list-rules":                           {"", "Rules.Name Rules.State"},
	"stepfunctions list-state-machines":           {"", "stateMachines.name stateMachines.type stateMachines.creationDate"},
	"servicediscovery list-services":              {"", "Services.Id Services.Name Services.InstanceCount"},
	"servicediscovery list-namespaces":            {"", "Namespaces.Id Namespaces.Name Namespaces.Type Namespaces.ServiceCount"},
	"sns list-topics":                             {"", "Topics.TopicArn"},
	"sqs list-queues":                             {"queue-name-prefix?", "QueueUrls"},
	"iam list-roles":                              {"", "Roles.RoleName Roles.CreateDate Roles.MaxSessionDuration"},
	"route53 list-hosted-zones":                   {"", "HostedZones.Id HostedZones.Name HostedZones.ResourceRecordSetCount HostedZones.Config.PrivateZone"},
	"cloudfront list-distributions":               {"", "DistributionList.Items.Id DistributionList.Items.Status DistributionList.Items.Enabled DistributionList.Items.LastModifiedTime"},
}

func catalog() string {
	var lines []string
	for key, op := range operations {
		line := key
		for _, opt := range strings.Fields(op.options) {
			name, optional := strings.CutSuffix(opt, "?")
			arg := "--" + name + " VALUE"
			if optional {
				arg = "[" + arg + "]"
			}
			line += " " + arg
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

var (
	namePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)
	simpleID    = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,254}$`)
	metadata    = regexp.MustCompile(`^[A-Za-z0-9_./:+@=-]{1,1000}$`)
	errDenied   = errors.New("Permit denied this operation or option. Run permit aws help for supported reads")
)

func (s scope) value(key, v string) (string, bool) {
	switch key {
	case "cluster", "clusters":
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
func (f fieldSet) filter(v any) any {
	switch val := v.(type) {
	case []any:
		result := make([]any, 0, len(val))
		for _, item := range val {
			if x := f.filter(item); x != nil {
				result = append(result, x)
			}
		}
		return result
	case map[string]any:
		if len(f) == 0 {
			return nil
		}
		result := map[string]any{}
		for k, sub := range f {
			if x := sub.filter(val[k]); x != nil {
				result[k] = x
			}
		}
		return result
	case string:
		if len(f) == 0 && metadata.MatchString(val) {
			return val
		}
	case float64, bool:
		if len(f) == 0 {
			return val
		}
	}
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
	result := fields.filter(raw).(map[string]any)
	for _, k := range []string{"NextToken", "nextToken", "ContinuationToken", "NextContinuationToken", "Marker", "NextMarker", "LastEvaluatedTableName", "IsTruncated"} {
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
