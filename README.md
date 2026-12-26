# AWS Radar

输入一个 IP，查出它**当前**属于你名下哪个 AWS 账号、哪个区域，以及对应的网卡、实例或 NAT 网关。也可以输入一个 URL，顺着 DNS 追到负载均衡、CloudFront、API Gateway，以及后面的机器。

适合核对安全组里那些来路不明的地址：先确认它是否属于自己账号里的某台机器、某个 NAT 或负载均衡。

## 先说清楚一件事

AWS 公布的公网地址段（`ip-ranges.amazonaws.com`）只能告诉你：

- 这个 IP 是否落在 Amazon 公布的地址段里
- 大概属于哪个区域、哪个服务（EC2、S3、CloudFront 等）

账号归属要靠你自己的凭证去查：同一个区域的公网地址池是大家共用的，地址段落在 Amazon 名下，只说明它是 AWS 的地址。要回答“这台机器在哪个账号、哪个区域”，必须扫各账号当前挂着的地址。

如果这些账号在同一个 AWS Organization 里，也可以在控制台用 **VPC IPAM → Public IP insights**。开通免费档并接入组织后，能看到各账号、各区域正在使用的公网 IPv4。这个脚本不依赖 IPAM，适合 4～5 个账号、多个区域的日常核对。

## 准备

本机需要：

- Python 3.10+
- 能访问这些账号的 AWS 凭证

每个账号配一个 profile 最直接：

```bash
aws configure --profile prod
aws configure --profile staging
aws configure --profile shared
```

也可以从管理账号扮演角色：

```bash
aws-radar lookup 203.0.113.10 \
  --role-name OrganizationAccountAccessRole \
  --accounts 111122223333,444455556666
```

查询身份至少需要这些只读权限：

- `sts:GetCallerIdentity`
- `ec2:DescribeRegions`
- `ec2:DescribeNetworkInterfaces`
- `ec2:DescribeAddresses`
- `ec2:DescribeInstances`
- `ec2:DescribeSecurityGroups`（`audit-sg`、`who-allows`、`stale`、`sg-users` 需要）
- `elasticloadbalancing:DescribeLoadBalancers`
- `elasticloadbalancing:DescribeListeners`
- `elasticloadbalancing:DescribeRules`
- `elasticloadbalancing:DescribeTargetGroups`
- `elasticloadbalancing:DescribeTargetHealth`
- `cloudfront:ListDistributions`（仅 `trace` 需要）
- `globalaccelerator:ListAccelerators`
- `globalaccelerator:ListListeners`
- `globalaccelerator:ListEndpointGroups`
- `apigateway:GET`（仅 `trace` 需要）
- `rds:DescribeDBInstances`（仅 `endpoint` 需要）
- `rds:DescribeDBClusters`（仅 `endpoint` 需要）
- `elasticache:DescribeReplicationGroups`（仅 `endpoint` 需要）
- `elasticache:DescribeCacheClusters`（仅 `endpoint` 需要）

## 安装

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

安装后使用 `aws-radar`。原来的 `aws-ip` 命令仍然可用，两个名字执行的是同一个工具。

## 用法

先确认本机能看到哪些 profile：

```bash
aws-radar profiles
```

查一个 IP：

```bash
aws-radar lookup 203.0.113.10 --profiles prod,staging,shared,dev
```

输出会类似：

```text
查询: 203.0.113.10

在你的 AWS 资源中找到 1 处：

1. 账号 111122223333（prod） / 区域 ap-northeast-1
   地址类型: 公网 IPv4
   资源: eni-0abc123prod → 实例 i-0webprod001（web-prod-1）
   对应私网 IP: 10.20.1.15
```

安全组里经常一次出现很多 IP。先导出一份清单，再反复查，会快很多：

```bash
aws-radar inventory --profiles prod,staging,shared,dev -o inventory.json
aws-radar lookup 203.0.113.10 --inventory inventory.json
aws-radar lookup --file sg-ips.txt --inventory inventory.json
```

直接核对安全组规则：

```bash
aws-radar audit-sg --profiles prod,staging,shared,dev --inventory inventory.json
aws-radar audit-sg --profiles prod,staging,shared,dev --inventory inventory.json --unmatched-hosts
```

按 IP 查到资源后，结果里会列出这台资源当前挂着的安全组。如果是 EC2，还会显示机型。外网 IP 会标明它是弹性 IP，还是实例启动时自动分配的公网 IP。

反查哪些安全组规则引用了某个资源：

```bash
aws-radar who-allows 203.0.113.10 --profiles prod,staging,shared,dev
aws-radar who-allows i-0webprod001 --profiles prod,staging,shared,dev
aws-radar who-allows my-alb-123.elb.ap-northeast-1.amazonaws.com --profiles prod,staging,shared,dev
```

它会找出规则里的网段包含这个资源地址，或者规则直接引用了这个资源所挂安全组的情况。

找出安全组里已经失效的单个 IP：

```bash
aws-radar stale --profiles prod,staging,shared,dev
aws-radar stale --inventory inventory.json --profiles prod,staging,shared,dev
```

已经知道实例 ID、账号 profile 和区域时：

```bash
aws-radar instance i-0webprod001 --profile prod --region ap-northeast-1
```

已经知道账号、区域和安全组名称，要看这个区域里哪些 EC2 和负载均衡器在用它：

```bash
aws-radar sg-users web --profile prod --region ap-northeast-1
```

如果同一区域的不同 VPC 里有同名安全组，结果会按安全组 ID 和 VPC 分开列出。

已经知道账号、区域和负载均衡 DNS，要看这个负载均衡器的基本信息：

```bash
aws-radar lb web-alb.elb.ap-northeast-1.amazonaws.com --profile prod --region ap-northeast-1
```

结果包括名称、类型、状态、方案、VPC、可用区、安全组和监听器。

查询 RDS、Aurora 或 ElastiCache 终端节点：

```bash
aws-radar endpoint mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com:3306 --profiles prod,staging,shared,dev
aws-radar endpoint 'redis://myredis.xxxxxx.ng.0001.apne1.cache.amazonaws.com:6379' --profiles prod,staging,shared,dev
aws-radar endpoint mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com --profile prod --region ap-northeast-1
```

结果包括资源类型、账号、区域、名称、引擎、版本、端口、状态和安全组。

直接用负载均衡器的 DNS 名查询：

```bash
aws-radar dns my-alb-1234567890.elb.ap-northeast-1.amazonaws.com --profiles prod,staging,shared,dev
```

它会找出这个 DNS 属于哪个账号、哪个区域，并列出负载均衡器自己的安全组、监听器、转发规则、后端实例，以及这些实例当前挂着的安全组。`dualstack.` 前缀和可用区别名，例如 `ap-northeast-1a.my-alb-....elb.ap-northeast-1.amazonaws.com`，也会识别成同一个负载均衡器。

追踪一个 URL：

```bash
aws-radar trace https://api.example.com/orders --profiles prod,staging,shared,dev
```

它会解析主机名和路径，跟随 DNS，再查找你账号里的负载均衡、CloudFront、API Gateway 或 Global Accelerator。如果落到 Application Load Balancer，还会按主机名和路径匹配转发规则，列出目标组、后端实例，以及负载均衡器和后端实例当前挂着的安全组。

没有真实账号时，可以用样例清单看输出格式：

```bash
aws-radar lookup 198.51.100.20 --inventory examples/sample-inventory.json --no-ranges
```

## 查不到时怎么理解

脚本查的是**此刻还挂在资源上的地址**。下面这些情况会显示找不到：

- 实例停过或重建过，原来的自动分配公网 IP 已经回到 AWS 地址池
- 地址属于其他客户的 AWS 账号
- 地址是办公室、合作方或第三方
- 资源在没扫到的账号或区域，或当前凭证没有权限
- Global Accelerator、CloudFront 这类任播地址，不会出现在某个区域的网卡上

私网 IP（如 `10.x`、`172.16.x`、`192.168.x`）可以查，但不同 VPC 里可能重复，结果里要同时看账号、区域和 VPC。

## 测试

```bash
pip install -e ".[dev]"
pytest
```
