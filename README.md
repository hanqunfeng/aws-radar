# AWS Radar

AWS Radar 用来回答这类问题：这个地址、这台机器、这个负载均衡、这个数据库，现在属于哪个 AWS 账号、哪个区域，后面还连着什么资源。

你可以给它这些输入：

- IP 地址
- 网站 URL
- 负载均衡器 DNS
- EC2 实例 ID
- 安全组名称
- RDS、Aurora、ElastiCache 的终端节点或连接串

它只做查询，不修改任何 AWS 资源。查到的是**当前**状态。实例停机、公网 IP 释放、负载均衡后端变化之后，结果也会跟着变。

命令名是 `aws-radar`。旧名字 `aws-ip` 仍然可用，两个名字执行的是同一个工具。

## 先准备这些

本机需要：

- Python 3.10 或更高版本
- AWS CLI，并且已经能访问你的账号
- 每个要查的账号，各准备一个 profile

一个账号配一个 profile 就够了，不用按区域分别再建。profile 里的默认区域可以不填。像 `lookup`、`trace` 这类命令，如果不写区域，会自动查询该账号当前已开通的全部区域。

```bash
aws configure --profile prod
aws configure --profile staging
aws configure --profile shared
aws configure --profile dev
```

配置完成后，先确认凭证可用：

```bash
aws sts get-caller-identity --profile prod
```

如果这些账号在同一个组织里，也可以不逐个配 profile，而是从管理账号扮演角色。见后面的 `--role-name`。

## 安装

进入仓库目录后执行：

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

`source .venv/bin/activate` 只对当前这个终端有效。新开一个终端后，需要再执行一次，或者直接使用完整路径：

```bash
./.venv/bin/aws-radar profiles
```

确认命令已经可用：

```bash
aws-radar --help
aws-radar profiles
```

`aws-radar profiles` 会列出本机已经配置好的 AWS profile。后面的例子里，`prod,staging,shared,dev` 要换成你自己的 profile 名。

## 先看懂几个常用参数

很多子命令都会用到下面这些参数。

| 参数 | 含义 | 不写时会怎样 |
| --- | --- | --- |
| `--profiles prod,staging` | 要查哪些账号。多个 profile 用英文逗号分隔，中间不要加空格 | 使用本机全部 profile |
| `--profile prod` | 只查这一个账号。`instance`、`sg-users`、`lb` 必须写它 | 这三条命令不写就会报错 |
| `--regions ap-northeast-1,ap-southeast-1` | 只查这些区域。多个区域用英文逗号分隔 | 查询该账号当前已开通的全部区域 |
| `--region ap-northeast-1` | 只查这一个区域。`instance`、`sg-users`、`lb` 必须写它 | 这三条命令不写就会报错 |
| `--json` | 用 JSON 输出，方便保存或给别的程序处理 | 输出给人看的文字 |
| `--workers 12` | 同时扫描多少个账号和区域 | 默认 12。机器较慢时可以改小 |
| `--role-name OrganizationAccountAccessRole` | 从当前身份扮演这个角色，进入其他账号 | 不扮演角色，直接使用 profile |
| `--accounts 111122223333,444455556666` | 配合 `--role-name`，指定要进入的账号 ID | 如果当前身份能列出组织账号，就查询组织内全部活跃账号 |
| `--source-profile mgmt` | 扮演角色时，用哪个 profile 作为起点 | 使用当前默认凭证 |
| `--inventory inventory.json` | 使用已经导出的 IP 清单，不再重新扫描全部网卡 | 现场扫描 AWS |

注意两组名字不要混用：

- `--profiles` 和 `--regions` 是复数，用在会扫描多个账号、多个区域的命令上
- `--profile` 和 `--region` 是单数，用在已经知道账号和区域的命令上

## 按你手头的信息选择命令

| 你已经知道什么 | 用哪条命令 |
| --- | --- |
| 一个 IP | `aws-radar lookup` |
| 一个网站 URL | `aws-radar trace` |
| 负载均衡器自己的 DNS，但不知道账号和区域 | `aws-radar dns` |
| 负载均衡器 DNS，并且知道账号和区域 | `aws-radar lb` |
| EC2 实例 ID、账号和区域 | `aws-radar instance` |
| 安全组名称、账号和区域 | `aws-radar sg-users` |
| 想知道哪些安全组规则引用了某个资源 | `aws-radar who-allows` |
| 想找出安全组里已经失效的单个 IP | `aws-radar stale` |
| RDS、Aurora、Redis 的地址 | `aws-radar endpoint` |
| 想先导出全部 IP，再反复查询 | `aws-radar inventory` |

查看某一条命令的全部参数：

```bash
aws-radar lookup --help
aws-radar trace --help
```

## lookup：用 IP 查资源

查出这个 IP 当前挂在哪个账号、哪个区域、哪块网卡或哪台实例上。结果还会包括安全组；如果是 EC2，还会显示机型，以及外网 IP 是弹性 IP 还是自动分配的公网 IP。

```bash
aws-radar lookup 203.0.113.10 --profiles prod,staging,shared,dev
```

这条命令的参数：

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `203.0.113.10` | 是，除非用了 `--file` | 要查的 IP。也可以写网段，例如 `10.20.1.0/24`，或写成 `203.0.113.10/32` |
| `--profiles` | 否 | 要扫描的账号。不写就扫描本机全部 profile |
| `--regions` | 否 | 要扫描的区域。不写就扫描各账号已开通区域 |
| `--file sg-ips.txt` | 否 | 从文件读取多个 IP，每行一个。以 `#` 开头的行会被忽略 |
| `--inventory inventory.json` | 否 | 使用已导出的清单。写了它，就不会再访问 AWS 做全量扫描 |
| `--json` | 否 | 输出 JSON |
| `--no-ranges` | 否 | 不查询 AWS 公开地址段。默认会附带说明这个公网 IP 是否落在 Amazon 公布的地址段里 |
| `--workers` | 否 | 并发数，默认 12 |
| `--role-name`、`--accounts`、`--source-profile` | 否 | 跨账号扮演角色时使用 |

一次查多个 IP：

```bash
aws-radar lookup 203.0.113.10 10.20.1.15 --profiles prod,staging
aws-radar lookup --file sg-ips.txt --profiles prod,staging,shared,dev
```

安全组里 IP 很多时，先导出清单再查，会快很多：

```bash
aws-radar inventory --profiles prod,staging,shared,dev -o inventory.json
aws-radar lookup 203.0.113.10 --inventory inventory.json
aws-radar lookup --file sg-ips.txt --inventory inventory.json
```

没有真实 AWS 账号时，可以用仓库里的样例清单看输出格式：

```bash
aws-radar lookup 203.0.113.10 --inventory examples/sample-inventory.json --no-ranges
```

结果大致是：

```text
查询: 203.0.113.10

在你的 AWS 资源中找到 1 处：

1. 账号 111122223333（prod） / 区域 ap-northeast-1
   地址类型: 公网 IPv4
   资源: eni-0abc123prod → 实例 i-0webprod001（web-prod-1）
   机型: t3.medium
   公网地址: 弹性 IP（eipalloc-0webprod）
   对应私网 IP: 10.20.1.15
   VPC: vpc-0prodTokyo
   安全组: sg-0webprod (web)
```

内网 IP 也可以查。不同 VPC 里可能出现相同的内网 IP，这时要同时看账号、区域和 VPC。

## inventory：导出 IP 清单

把指定账号、指定区域里当前挂着的公网 IP、内网 IP 和 IPv6 导出成文件。后面的 `lookup`、`audit-sg`、`stale` 可以反复使用这份清单。

```bash
aws-radar inventory --profiles prod,staging,shared,dev -o inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `-o inventory.json` 或 `--output inventory.json` | 否 | 清单保存到哪个文件。不写就保存为当前目录下的 `inventory.json` |
| `--profiles` | 否 | 要导出哪些账号 |
| `--regions` | 否 | 要导出哪些区域 |
| `--workers` | 否 | 并发数，默认 12 |
| `--role-name`、`--accounts`、`--source-profile` | 否 | 跨账号扮演角色时使用 |

清单只代表导出那一刻的状态。机器新建、释放或换 IP 之后，需要重新执行一次 `inventory`。

## trace：用 URL 查后面的资源

输入完整 URL，工具会取出主机名、端口和路径，解析 DNS，再查找负载均衡、CloudFront、API Gateway、Global Accelerator，以及后面的实例。

```bash
aws-radar trace https://api.example.com/orders --profiles prod,staging,shared,dev
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `https://api.example.com/orders` | 是 | 要追踪的 URL。也可以只写主机名，例如 `api.example.com`。不写 `https://` 时，按 `https` 处理 |
| `--profiles` | 否 | 要扫描的账号 |
| `--regions` | 否 | 要扫描的区域 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 并发数，默认 12 |
| `--role-name`、`--accounts`、`--source-profile` | 否 | 跨账号扮演角色时使用 |

路径很重要。同一个负载均衡可能按路径把 `/orders` 和 `/users` 转到不同后端。只写域名时，工具仍会查询，但可能只能列出更多可能的后端。

## dns：用负载均衡 DNS 查资源

当你手里是负载均衡器自己的 DNS，但还不知道它在哪个账号、哪个区域时，用这条命令。

```bash
aws-radar dns my-alb-1234567890.elb.ap-northeast-1.amazonaws.com --profiles prod,staging,shared,dev
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| DNS 名 | 是 | 负载均衡器 DNS，例如 `my-alb-123.elb.ap-northeast-1.amazonaws.com` |
| `--profiles` | 否 | 要扫描的账号 |
| `--regions` | 否 | 要扫描的区域。DNS 名里通常已经带有区域，工具会优先查这个区域 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 并发数，默认 12 |

这些写法都会识别成同一个负载均衡器：

- `dualstack.my-alb-123.elb.ap-northeast-1.amazonaws.com`
- `ap-northeast-1a.my-alb-123.elb.ap-northeast-1.amazonaws.com`
- `internal-my-alb-123.elb.ap-northeast-1.amazonaws.com`

结果包括账号、区域、负载均衡器安全组、监听器、转发规则、后端实例，以及这些实例的安全组。

业务域名，例如 `api.example.com`，不要用 `dns`，请用 `trace`。

## lb：已知账号和区域时，查负载均衡基本信息

如果你已经知道账号和区域，用这条命令更快，因为它只查这一个账号的这一个区域。

```bash
aws-radar lb my-alb-123.elb.ap-northeast-1.amazonaws.com --profile prod --region ap-northeast-1
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| DNS 名 | 是 | 负载均衡器 DNS |
| `--profile prod` | 是 | 这个负载均衡器所在账号的 profile |
| `--region ap-northeast-1` | 是 | 这个负载均衡器所在区域 |
| `--json` | 否 | 输出 JSON |

结果包括名称、类型、状态、是否对公网开放、VPC、可用区、安全组和监听器。

## instance：已知实例 ID 时查 EC2

```bash
aws-radar instance i-0webprod001 --profile prod --region ap-northeast-1
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `i-0webprod001` | 是 | EC2 实例 ID |
| `--profile prod` | 是 | 这台实例所在账号的 profile |
| `--region ap-northeast-1` | 是 | 这台实例所在区域 |
| `--json` | 否 | 输出 JSON |

结果包括状态、机型、名称、内网 IP、外网 IP、外网 IP 是弹性 IP 还是自动分配的公网 IP、VPC、子网和安全组。

## who-allows：反查谁引用了这个资源

查出哪些安全组规则指向了某个 IP、某台实例，或某个负载均衡器。规则里的网段包含这个资源的地址，或者规则直接引用了这个资源挂着的安全组，都会被列出来。

```bash
aws-radar who-allows 203.0.113.10 --profiles prod,staging,shared,dev
aws-radar who-allows i-0webprod001 --profiles prod,staging,shared,dev
aws-radar who-allows my-alb-123.elb.ap-northeast-1.amazonaws.com --profiles prod,staging,shared,dev
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| 查询对象 | 是 | 可以是 IP、实例 ID，或负载均衡器 DNS |
| `--profiles` | 否 | 要扫描的账号。反查会查看这些账号里的安全组 |
| `--regions` | 否 | 要扫描的区域 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 并发数，默认 12 |

## audit-sg：核对安全组里的网段

扫描安全组规则，并标出每条网段当前对应到了哪些资源。

```bash
aws-radar audit-sg --profiles prod,staging,shared,dev
aws-radar audit-sg --profiles prod,staging,shared,dev --inventory inventory.json
aws-radar audit-sg --profiles prod,staging,shared,dev --inventory inventory.json --unmatched-hosts
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `--profiles` | 否 | 要扫描哪些账号的安全组 |
| `--regions` | 否 | 要扫描哪些区域 |
| `--inventory inventory.json` | 否 | 用已有 IP 清单做对照。不写就先现场生成清单 |
| `--unmatched-hosts` | 否 | 只显示当前找不到对应资源的单个主机地址，也就是 `/32` 或 IPv6 `/128` |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 生成清单时的并发数，默认 12 |

`0.0.0.0/0` 和 `::/0` 不会出现在结果里。

## stale：找出安全组里已经失效的单个 IP

这条命令会扫描指定账号、指定区域里的全部安全组，找出规则中的单个 IP。如果当前清单里已经没有资源挂着这个地址，就会把它列出来。

```bash
aws-radar stale --profiles prod,staging,shared,dev
aws-radar stale --profiles prod,staging,shared,dev --inventory inventory.json
aws-radar stale --profiles prod,staging,shared,dev --allowlist allowlist.txt
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `--profiles` | 否 | 要扫描哪些账号。不写就扫描本机全部 profile |
| `--regions` | 否 | 要扫描哪些区域。不写就扫描各账号已开通区域 |
| `--inventory inventory.json` | 否 | 用已有清单判断这个 IP 现在还在不在。不写就先现场导出清单 |
| `--allowlist allowlist.txt` | 否 | 白名单文件。名单里的 IP 或网段即使不在你的 AWS 账号里，也不会被当成失效地址。`--whitelist` 是同一个参数的另一个名字 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 生成清单时的并发数，默认 12 |

它只检查单个主机地址，不检查 `10.0.0.0/8` 这种网段。公司出口 IP、合作方地址如果仍在使用，请写进白名单。

白名单每行写一个 IP 或网段，空行和以 `#` 开头的行会被忽略：

```text
# 公司出口
203.0.113.50
# 合作方网段
198.51.100.0/24
```

如果白名单里写了 `198.51.100.0/24`，那么安全组里的 `198.51.100.8/32` 也不会被当成失效地址。

结果大致是：

```text
找到 1 条失效的主机地址规则。
这些规则写的是单个 IP，但当前扫描到的账号和区域里，已经没有资源挂着这个地址。

共 1 条安全组网段规则：

111122223333（prod） ap-northeast-1  sg-0abc111（web-alb）  入站  tcp 443-443  198.51.100.8/32
  → 当前清单里没有匹配到你账号下的资源
```

## sg-users：看某个安全组被谁使用

已知账号、区域和安全组名称时，列出这个区域里正在使用它的 EC2 和负载均衡器。

```bash
aws-radar sg-users web --profile prod --region ap-northeast-1
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `web` | 是 | 安全组名称，不是安全组 ID |
| `--profile prod` | 是 | 安全组所在账号的 profile |
| `--region ap-northeast-1` | 是 | 安全组所在区域 |
| `--json` | 否 | 输出 JSON |

同一个区域的不同 VPC 里可以有同名安全组。如果出现这种情况，结果会按安全组 ID 和 VPC 分开列出。

## endpoint：查 RDS、Aurora、Redis

输入数据库或 Redis 的主机名、`主机:端口`，或连接串，查出它对应的资源。

```bash
aws-radar endpoint mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com:3306 --profiles prod,staging,shared,dev
aws-radar endpoint 'redis://myredis.xxxxxx.ng.0001.apne1.cache.amazonaws.com:6379' --profiles prod,staging,shared,dev
aws-radar endpoint 'jdbc:mysql://mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com:3306/app' --profiles prod,staging,shared,dev
```

如果已经知道账号和区域：

```bash
aws-radar endpoint mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com --profile prod --region ap-northeast-1
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| 终端节点 | 是 | 可以是主机名、`host:port`、`redis://...`、`rediss://...`，或 `jdbc:mysql://...` 这类连接串。连接串里如果有特殊字符，请用引号括起来 |
| `--profiles` | 否 | 要扫描的账号。和 `--profile` 同时出现时，以 `--profile` 为准 |
| `--profile prod` | 否 | 只查这一个账号 |
| `--regions` | 否 | 要扫描的区域 |
| `--region ap-northeast-1` | 否 | 只查这一个区域。和 `--regions` 同时出现时，以 `--region` 为准 |
| `--json` | 否 | 输出 JSON |
| `--role-name`、`--accounts`、`--source-profile` | 否 | 跨账号扮演角色时使用 |

如果没写区域，而主机名里已经带有 `ap-northeast-1` 这样的区域名，工具会先只查这个区域。ElastiCache 地址里常见的是 `apne1` 这种缩写，工具不一定能从名字里判断区域，这时会扫描已开通区域。

结果包括资源类型、账号、区域、名称、引擎、版本、端口、状态和安全组。当前支持：

- RDS 实例
- Aurora 集群地址和只读地址
- ElastiCache Redis 的主节点、只读、配置终端节点和单节点地址

## profiles：查看本机有哪些 profile

```bash
aws-radar profiles
```

这条命令没有额外参数。它只读取本机 AWS 配置，不访问你的云资源。

## 跨账号扮演角色

如果管理账号可以扮演其他账号里的角色，可以这样查：

```bash
aws-radar lookup 203.0.113.10 \
  --source-profile mgmt \
  --role-name OrganizationAccountAccessRole \
  --accounts 111122223333,444455556666
```

| 参数 | 含义 |
| --- | --- |
| `--source-profile mgmt` | 用哪个本地 profile 去发起扮演角色 |
| `--role-name OrganizationAccountAccessRole` | 目标账号里要扮演的角色名 |
| `--accounts` | 要进入的账号 ID，多个账号用逗号分隔 |

使用 `--role-name` 后，工具按账号 ID 扫描，不再使用 `--profiles`。

## 需要的只读权限

查询身份至少需要这些权限：

- `sts:GetCallerIdentity`
- `ec2:DescribeRegions`
- `ec2:DescribeNetworkInterfaces`
- `ec2:DescribeAddresses`
- `ec2:DescribeInstances`
- `ec2:DescribeSecurityGroups`，`audit-sg`、`who-allows`、`stale`、`sg-users` 需要
- `elasticloadbalancing:DescribeLoadBalancers`
- `elasticloadbalancing:DescribeListeners`
- `elasticloadbalancing:DescribeRules`
- `elasticloadbalancing:DescribeTargetGroups`
- `elasticloadbalancing:DescribeTargetHealth`
- `cloudfront:ListDistributions`，`trace` 需要
- `globalaccelerator:ListAccelerators`，`trace` 需要
- `globalaccelerator:ListListeners`，`trace` 需要
- `globalaccelerator:ListEndpointGroups`，`trace` 需要
- `apigateway:GET`，`trace` 需要
- `rds:DescribeDBInstances`，`endpoint` 需要
- `rds:DescribeDBClusters`，`endpoint` 需要
- `elasticache:DescribeReplicationGroups`，`endpoint` 需要
- `elasticache:DescribeCacheClusters`，`endpoint` 需要

建议单独做一个只读 profile 来跑这些命令，不要直接使用管理员账号。

## 查不到时怎么看

工具查的是此刻还挂在资源上的地址。下面这些情况会显示找不到：

- 实例停过或重建过，原来自动分配的公网 IP 已经回到 AWS 地址池
- 这个地址属于其他 AWS 账号
- 这个地址是办公室、合作方或第三方的地址
- 资源在没有扫描到的账号或区域里，或者当前凭证没有权限
- Global Accelerator、CloudFront 这类地址不会作为某个区域里的普通网卡地址出现

AWS 公布的公网地址段只能说明一个 IP 属于 Amazon，以及大概是哪个区域、哪个服务。它不能说明这个 IP 属于哪个客户账号。要确认是不是你的资源，必须用你自己的凭证去查。

## 测试

```bash
pip install -e ".[dev]"
pytest
```
