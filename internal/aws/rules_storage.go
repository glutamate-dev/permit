package aws

import "github.com/glutamate-dev/permit/internal/policy"

var storageReads = []Operation{

	{
		Key: "ecr describe-repositories", Revision: 1, IAM: "ecr:DescribeRepositories",
		Options: []policy.Option{
			{Name: "repository-names", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"repositories.repositoryName"},
		Fields: []string{
			"repositories.repositoryName", "repositories.createdAt",
			"repositories.imageTagMutability",
		},
	},

	{
		Key: "ecr describe-images", Revision: 1, IAM: "ecr:DescribeImages",
		Options: []policy.Option{
			{Name: "repository-name", Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"imageDetails.imageDigest"},
		Fields: []string{
			"imageDetails.imageDigest", "imageDetails.imageSizeInBytes",
			"imageDetails.imagePushedAt",
		},
	},

	{
		Key: "rds describe-db-instances", Revision: 1, IAM: "rds:DescribeDBInstances",
		Options: []policy.Option{
			{Name: "db-instance-identifier", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"DBInstances.DBInstanceIdentifier"},
		Fields: []string{
			"DBInstances.DBInstanceIdentifier", "DBInstances.DBInstanceStatus",
			"DBInstances.DBInstanceClass", "DBInstances.Engine", "DBInstances.EngineVersion",
			"DBInstances.MultiAZ", "DBInstances.StorageEncrypted", "DBInstances.AllocatedStorage",
		},
	},

	{
		Key: "rds describe-db-clusters", Revision: 1, IAM: "rds:DescribeDBClusters",
		Options: []policy.Option{
			{Name: "db-cluster-identifier", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"DBClusters.DBClusterIdentifier"},
		Fields: []string{
			"DBClusters.DBClusterIdentifier", "DBClusters.Status", "DBClusters.Engine",
			"DBClusters.EngineVersion", "DBClusters.StorageEncrypted",
			"DBClusters.DBClusterMembers.DBInstanceIdentifier",
			"DBClusters.DBClusterMembers.IsClusterWriter",
		},
	},

	{
		Key: "redshift describe-clusters", Revision: 1, IAM: "redshift:DescribeClusters",
		Options: []policy.Option{
			{Name: "cluster-identifier", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Clusters.ClusterIdentifier"},
		Fields: []string{
			"Clusters.ClusterIdentifier", "Clusters.ClusterStatus",
			"Clusters.ClusterAvailabilityStatus", "Clusters.NodeType", "Clusters.NumberOfNodes",
			"Clusters.Encrypted",
		},
	},

	{
		Key: "elasticache describe-cache-clusters", Revision: 1, IAM: "elasticache:DescribeCacheClusters",
		Options: []policy.Option{
			{Name: "cache-cluster-id", Optional: true, Resource: true},
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"CacheClusters.CacheClusterId"},
		Fields: []string{
			"CacheClusters.CacheClusterId", "CacheClusters.CacheClusterStatus",
			"CacheClusters.CacheNodeType", "CacheClusters.NumCacheNodes", "CacheClusters.Engine",
			"CacheClusters.EngineVersion",
		},
	},

	{
		Key: "elasticache describe-replication-groups", Revision: 1, IAM: "elasticache:DescribeReplicationGroups",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"ReplicationGroups.ReplicationGroupId"},
		Fields: []string{
			"ReplicationGroups.ReplicationGroupId", "ReplicationGroups.Status",
			"ReplicationGroups.MemberClusters",
		},
	},

	{
		Key: "dynamodb list-tables", Revision: 1, IAM: "dynamodb:ListTables",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"TableNames"},
		Fields: []string{
			"TableNames",
		},
	},

	{
		Key: "dynamodb describe-table", Revision: 1, IAM: "dynamodb:DescribeTable",
		Options: []policy.Option{
			{Name: "table-name", Resource: true},
		},
		Names: []string{"Table.TableName"},
		Fields: []string{
			"Table.TableName", "Table.TableStatus", "Table.ItemCount", "Table.TableSizeBytes",
			"Table.DeletionProtectionEnabled",
		},
	},

	{
		Key: "s3api list-buckets", Revision: 1, IAM: "s3:ListAllMyBuckets",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"Buckets.Name"},
		Fields: []string{
			"Buckets.Name", "Buckets.CreationDate", "Buckets.BucketRegion",
		},
	},

	{
		Key: "efs describe-file-systems", Revision: 1, IAM: "elasticfilesystem:DescribeFileSystems",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"FileSystems.FileSystemId"},
		Fields: []string{
			"FileSystems.FileSystemId", "FileSystems.LifeCycleState", "FileSystems.Encrypted",
			"FileSystems.SizeInBytes.Value",
		},
	},

	{
		Key: "opensearch list-domain-names", Revision: 1, IAM: "es:ListDomainNames",
		Names: []string{"DomainNames.DomainName"},
		Fields: []string{
			"DomainNames.DomainName", "DomainNames.EngineType",
		},
	},

	{
		Key: "backup list-backup-vaults", Revision: 1, IAM: "backup:ListBackupVaults",
		Options: []policy.Option{
			{Name: "max-items", Optional: true, Limit: "1..1000"},
		},
		Names: []string{"BackupVaultList.BackupVaultName"},
		Fields: []string{
			"BackupVaultList.BackupVaultName", "BackupVaultList.NumberOfRecoveryPoints",
			"BackupVaultList.Locked",
		},
	},
}
