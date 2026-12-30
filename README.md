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

命令名是 `aws-radar`。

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

中国区账号请按后面的「中国区账号」配置凭证、权限和区域。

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

zsh 可以按 Tab 补全 `aws-radar` 的子命令和参数。补全脚本在项目的 `completions/_aws-radar`。本机把它软连接到 zsh 的补全目录：

```bash
mkdir -p ~/.zfunc
ln -s "$(pwd)/completions/_aws-radar" ~/.zfunc/_aws-radar
```

如果你的 `~/.zshrc` 还没有把 `~/.zfunc` 放进 `fpath`，加上：

```bash
fpath+=~/.zfunc
autoload -Uz compinit && compinit
```

然后新开一个终端。之后可以这样用：

```bash
aws-radar <Tab>
aws-radar lookup --profiles <Tab>
```

`aws-radar profiles` 会列出本机已经配置好的 AWS profile。后面的例子里，`prod,staging,shared,dev` 要换成你自己的 profile 名。

## 先看懂几个常用参数

很多子命令都会用到下面这些参数。

| 参数 | 含义 | 不写时会怎样 |
| --- | --- | --- |
| `--profiles prod,staging` | 要查哪些账号。多个 profile 用英文逗号分隔，中间不要加空格 | 现场查询时使用本机全部 profile。写了 `--inventory` 且没写账号参数时，搜索整份快照 |
| `--profile prod` | 只查这一个账号。`instance`、`sg-users` 必须写它 | 这两条命令不写就会报错 |
| `--regions ap-northeast-1,ap-southeast-1` | 只查这些区域。多个区域用英文逗号分隔 | 查询该账号当前已开通的全部区域。离线查询时，`region` 为 `global` 的 CloudFront、Global Accelerator 仍参与匹配。中国区账号也可以显式写出 `cn-north-1,cn-northwest-1` |
| `--region ap-northeast-1` | 只查这一个区域。`instance`、`sg-users` 必须写它 | `instance`、`sg-users` 不写就会报错 |
| `--json` | 用 JSON 输出，方便保存或给别的程序处理 | 输出给人看的文字 |
| `--workers 12` | 同时扫描多少个账号和区域 | 默认 12。机器较慢时可以改小 |
| `--role-name OrganizationAccountAccessRole` | 从当前身份扮演这个角色，进入其他账号 | 不扮演角色，直接使用 profile |
| `--accounts 111122223333,444455556666` | 配合 `--role-name`，指定要进入的账号 ID | 如果当前身份能列出组织账号，就查询组织内全部活跃账号 |
| `--source-profile mgmt` | 扮演角色时，用哪个 profile 作为起点 | 使用当前默认凭证。离线查询时忽略 |
| `--inventory inventory.json` | 使用已经导出的完整快照，不再访问 AWS | 现场扫描 AWS |

注意两组名字不要混用：

- `--profiles` 和 `--regions` 是复数，用在会扫描多个账号、多个区域的命令上
- `--profile` 和 `--region` 是单数，用在已经知道账号和区域的命令上

写了 `--inventory` 后，查询只读这一份快照。`lookup --inventory` 搜索整份文件，忽略 `--profiles`、`--regions`、`--accounts`。其他命令如果同时写了 `--profiles`，按快照里的 `account_label` 或 `profile` 过滤；写了 `--accounts` 则按 `account_id` 过滤。只写了 `--role-name`、没有 `--accounts` 时会报错，需要补上 `--accounts`，或去掉角色参数后搜索整份快照。

旧的仅含 IP 的清单不能再用于 `--inventory`。查询或合并时会提示重新执行 `inventory`，导出完整快照。

## 按你手头的信息选择命令

| 你已经知道什么 | 用哪条命令 |
| --- | --- |
| 一个 IP | `aws-radar lookup` |
| 一个网站 URL | `aws-radar trace` |
| 负载均衡器自己的 DNS | `aws-radar lb` |
| EC2 实例 ID、账号和区域 | `aws-radar instance` |
| 安全组名称、账号和区域 | `aws-radar sg-users` |
| 想知道哪些安全组规则引用了某个资源 | `aws-radar who-allows` |
| 想找出安全组里已经失效的单个 IP | `aws-radar stale` |
| RDS、Aurora、Redis 的地址 | `aws-radar endpoint` |
| 想先导出完整快照，再反复离线查询 | `aws-radar inventory` |
| 想把多份账号快照合成一份查询文件 | `aws-radar merge-inventory` |

查看某一条命令的全部参数：

```bash
aws-radar lookup --help
aws-radar trace --help
```

## lookup：用 IP 查资源

查出这个 IP 当前挂在哪个账号、哪个区域、哪块网卡或哪台实例上。结果还会包括安全组；如果是 EC2，还会显示机型，以及外网 IP 是弹性 IP 还是自动分配的公网 IP。查单个公网 IP 时，会先按 AWS 公开地址段提示的区域扫描；这个区域没有找到资源时，再扫其余已开通区域。

```bash
aws-radar lookup 203.0.113.10 --profiles prod,staging,shared,dev
```

这条命令的参数：

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `203.0.113.10` | 是，除非用了 `--file` | 要查的 IP。也可以写网段，例如 `10.20.1.0/24`，或写成 `203.0.113.10/32` |
| `--profiles` | 否 | 要扫描的账号。不写就扫描本机全部 profile |
| `--regions` | 否 | 要扫描的区域。不写时，单个公网 IP 会先查地址段提示的区域 |
| `--file sg-ips.txt` | 否 | 从文件读取多个 IP，每行一个。以 `#` 开头的行会被忽略 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不会再访问 AWS，并搜索整份快照 |
| `--json` | 否 | 输出 JSON |
| `--no-ranges` | 否 | 不查询 AWS 公开地址段。默认会附带说明这个公网 IP 是否落在 Amazon 公布的地址段里 |
| `--workers` | 否 | 并发数，默认 12 |
| `--role-name`、`--accounts`、`--source-profile` | 否 | 跨账号扮演角色时使用 |

一次查多个 IP：

```bash
aws-radar lookup 203.0.113.10 10.20.1.15 --profiles prod,staging
aws-radar lookup --file sg-ips.txt --profiles prod,staging,shared,dev
```

安全组里 IP 很多时，先导出快照再查，会快很多：

```bash
aws-radar inventory --profiles prod,staging,shared,dev -o inventory.json
aws-radar lookup 203.0.113.10 --inventory inventory.json
aws-radar lookup --file sg-ips.txt --inventory inventory.json
```

没有真实 AWS 账号时，可以用仓库里的样例快照看输出格式：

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
   私网 IP: 10.20.1.15
   公网 IP: 203.0.113.10（弹性 IP，eipalloc-0webprod）
   VPC: vpc-0prodTokyo
   安全组: sg-0webprod (web)
```

查询内网 IP 时，结果字段与上面相同。资源如果同时有公网 IP，也会显示出来，并标明是弹性 IP 还是自动分配的公网 IP。不同 VPC 里可能出现相同的内网 IP，这时要同时看账号、区域和 VPC。

## inventory：导出完整快照

把指定账号、指定区域里查询会用到的资源导出成一份完整快照。快照里有 IP、实例、负载均衡、入口资源、安全组和数据库终端节点。后面的 `lookup`、`lb`、`trace`、`who-allows`、`audit-sg`、`stale`、`instance`、`sg-users`、`endpoint` 都可以只读这份文件，不再访问 AWS。

完整快照比以前的 IP 清单更耗时。可以一次导出多个账号，也可以按账号分别导出，再用 `merge-inventory` 合并。某个账号变更时，只重扫该账号。

一次导出多个账号：

```bash
aws-radar inventory --profiles prod,staging,shared,dev -o inventory.json
```

按账号导出后再合并：

```bash
aws-radar inventory --profiles prod -o snapshots/prod.json
aws-radar inventory --profiles staging -o snapshots/staging.json
aws-radar merge-inventory snapshots/prod.json snapshots/staging.json -o inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `-o inventory.json` 或 `--output inventory.json` | 否 | 快照保存到哪个文件。不写就保存为当前目录下的 `inventory.json` |
| `--profiles` | 否 | 要导出哪些账号 |
| `--regions` | 否 | 要导出哪些区域 |
| `--workers` | 否 | 并发数，默认 12 |
| `--role-name`、`--accounts`、`--source-profile` | 否 | 跨账号扮演角色时使用 |

导出摘要会列出 IP、实例、负载均衡、入口、安全组、终端节点的数量。某个账号或区域失败时，失败项写入快照的 `issues`，其余范围继续导出。

快照只代表导出那一刻的状态。机器新建、释放或换 IP 之后，需要重新执行一次 `inventory`。旧的仅含 IP 的清单需要重新导出完整快照后，才能继续用于离线查询。

`inventory` 需要后面「需要的只读权限」里列出的全部权限。中国区账号见「中国区账号」。

## merge-inventory：合并账号快照

把多份完整快照合并成一份查询文件。合并只读本地文件，不访问 AWS。

```bash
aws-radar merge-inventory snapshots/prod.json snapshots/staging.json -o inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| 快照文件 | 是 | 要合并的完整快照，至少一份。输入必须是新格式 |
| `-o inventory.json` 或 `--output inventory.json` | 否 | 合并结果保存到哪个文件。不写就保存为当前目录下的 `inventory.json` |

按 `account_id` 合并。同一个 `account_id` 出现多次时，保留该账号导出时间更新的那一份；时间相同则保留命令行里后出现的那一份。被替换账号的扫描范围、失败项和各资源块整账号替换。

查询命令如果直接拿到单账号快照，也可以查，结果里只有这一个账号。

## 用样例快照离线查询

没有真实 AWS 账号时，可以用 `examples/sample-inventory.json` 看离线查询。样例里保留了 `lookup` 用的 IP，并补了实例、负载均衡、CloudFront、安全组和数据库终端节点。

```bash
aws-radar lookup 203.0.113.10 --inventory examples/sample-inventory.json --no-ranges
aws-radar lb web-tokyo-1234567890.ap-northeast-1.elb.amazonaws.com --inventory examples/sample-inventory.json
aws-radar trace https://web.example.com/orders --inventory examples/sample-inventory.json
aws-radar who-allows 203.0.113.10 --inventory examples/sample-inventory.json
aws-radar audit-sg --inventory examples/sample-inventory.json
aws-radar instance i-0webprod001 --profile prod --region ap-northeast-1 --inventory examples/sample-inventory.json
aws-radar endpoint prod-mysql.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com --inventory examples/sample-inventory.json
```

`trace`、`lb` 仍会做 DNS 解析。样例里的域名不一定能解析到真实地址，但入口和负载均衡仍按名字匹配。

## trace：用 URL 查后面的资源

输入完整 URL，工具会取出主机名、端口和路径，解析 DNS，再查找负载均衡、CloudFront、API Gateway、Global Accelerator，以及后面的实例。

```bash
aws-radar trace https://api.example.com/orders --profiles prod,staging,shared,dev
aws-radar trace https://api.example.com/orders --inventory inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `https://api.example.com/orders` | 是 | 要追踪的 URL。也可以只写主机名，例如 `api.example.com`。不写 `https://` 时，按 `https` 处理 |
| `--profiles` | 否 | 要扫描的账号。写了 `--inventory` 时，按快照里的账号标签或 profile 过滤 |
| `--regions` | 否 | 要扫描的区域。离线查询时，全球入口仍参与匹配 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS，但仍会做 DNS 解析 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 并发数，默认 12 |
| `--role-name`、`--accounts`、`--source-profile` | 否 | 跨账号扮演角色时使用 |

路径很重要。同一个负载均衡可能按路径把 `/orders` 和 `/users` 转到不同后端。只写域名时，工具仍会查询，但可能只能列出更多可能的后端。命中的规则会继续展开到目标组和后端；如果后端是 EC2，展示内容与 `lb` 相同。按名字找到入口后，不再反查解析出来的 IP。没找到入口时，仍会用这些 IP 查找实例等账号资源。输入本身是 IP 时，不再查找入口，直接反查该 IP。公网 IP 会先按 AWS 公开地址段提示的区域扫描；这个区域没有找到资源时，再扫其余已开通区域。

## lb：用负载均衡 DNS 查资源

当你手里是负载均衡器自己的 DNS 时，用这条命令。不知道账号时也可以查。`dns` 是同一条命令的别名。

```bash
aws-radar lb my-alb-1234567890.elb.ap-northeast-1.amazonaws.com --profiles prod,staging,shared,dev
aws-radar lb my-alb-1234567890.elb.ap-northeast-1.amazonaws.com --inventory inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| DNS 名 | 是 | 负载均衡器 DNS，例如 `my-alb-123.elb.ap-northeast-1.amazonaws.com` |
| `--profiles` | 否 | 要扫描的账号。写了 `--inventory` 时，按快照里的账号标签或 profile 过滤 |
| `--regions` | 否 | 要扫描的区域。DNS 名里通常已经带有区域，工具会优先查这个区域 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS，但仍会做 DNS 解析 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 并发数，默认 12 |

这些写法都会识别成同一个负载均衡器：

- `dualstack.my-alb-123.elb.ap-northeast-1.amazonaws.com`
- `ap-northeast-1a.my-alb-123.elb.ap-northeast-1.amazonaws.com`
- `internal-my-alb-123.elb.ap-northeast-1.amazonaws.com`

结果包括账号、区域、状态、可用区、负载均衡器安全组、监听器、转发规则。转发规则会继续展开到目标组和后端；如果后端是 EC2，会显示机型、状态、私网 IP、公网 IP，以及公网 IP 是弹性 IP 还是自动分配的公网 IP。

业务域名，例如 `api.example.com`，不要用 `lb`，请用 `trace`。

## instance：已知实例 ID 时查 EC2

```bash
aws-radar instance i-0webprod001 --profile prod --region ap-northeast-1
aws-radar instance i-0webprod001 --profile prod --region ap-northeast-1 --inventory inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `i-0webprod001` | 是 | EC2 实例 ID |
| `--profile prod` | 是 | 这台实例所在账号的 profile。写了 `--inventory` 时，用它过滤快照 |
| `--region ap-northeast-1` | 是 | 这台实例所在区域。写了 `--inventory` 时，用它过滤快照 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS |
| `--json` | 否 | 输出 JSON |

结果包括状态、机型、名称、内网 IP、外网 IP、外网 IP 是弹性 IP 还是自动分配的公网 IP、VPC、子网和安全组。

## who-allows：反查谁引用了这个资源

查出哪些安全组规则指向了某个 IP、某台实例，或某个负载均衡器。规则里的网段包含这个资源的地址，或者规则直接引用了这个资源挂着的安全组，都会被列出来。

```bash
aws-radar who-allows 203.0.113.10 --profiles prod,staging,shared,dev
aws-radar who-allows i-0webprod001 --profiles prod,staging,shared,dev
aws-radar who-allows my-alb-123.elb.ap-northeast-1.amazonaws.com --profiles prod,staging,shared,dev
aws-radar who-allows 203.0.113.10 --inventory inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| 查询对象 | 是 | 可以是 IP、实例 ID，或负载均衡器 DNS |
| `--profiles` | 否 | 要扫描的账号。反查会查看这些账号里的安全组。写了 `--inventory` 时，按快照过滤 |
| `--regions` | 否 | 要扫描的区域 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS。查负载均衡 DNS 时仍会做 DNS 解析 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 并发数，默认 12 |

## audit-sg：核对安全组里的网段

扫描安全组规则，并标出每条网段当前对应到了哪些资源。

```bash
aws-radar audit-sg --profiles prod,staging,shared,dev
aws-radar audit-sg --inventory inventory.json
aws-radar audit-sg --inventory inventory.json --unmatched-hosts
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `--profiles` | 否 | 要扫描哪些账号的安全组。写了 `--inventory` 时，按快照过滤安全组 |
| `--regions` | 否 | 要扫描哪些区域 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS。安全组按账号和区域过滤，网段对照使用快照中的全部 IP |
| `--unmatched-hosts` | 否 | 只显示当前找不到对应资源的单个主机地址，也就是 `/32` 或 IPv6 `/128` |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 现场扫描时的并发数，默认 12 |

`0.0.0.0/0` 和 `::/0` 不会出现在结果里。

## stale：找出安全组里已经失效的单个 IP

这条命令会扫描指定账号、指定区域里的全部安全组，找出规则中的单个 IP。如果当前清单里已经没有资源挂着这个地址，就会把它列出来。

```bash
aws-radar stale --profiles prod,staging,shared,dev
aws-radar stale --inventory inventory.json
aws-radar stale --inventory inventory.json --allowlist allowlist.txt
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `--profiles` | 否 | 要扫描哪些账号。不写就扫描本机全部 profile。写了 `--inventory` 且没写账号参数时，搜索整份快照 |
| `--regions` | 否 | 要扫描哪些区域。不写就扫描各账号已开通区域 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS。安全组按账号和区域过滤，IP 对照使用快照中的全部地址 |
| `--allowlist allowlist.txt` | 否 | 白名单文件。名单里的 IP 或网段即使不在你的 AWS 账号里，也不会被当成失效地址。`--whitelist` 是同一个参数的另一个名字 |
| `--json` | 否 | 输出 JSON |
| `--workers` | 否 | 现场扫描时的并发数，默认 12 |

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
aws-radar sg-users web --profile prod --region ap-northeast-1 --inventory inventory.json
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| `web` | 是 | 安全组名称，不是安全组 ID |
| `--profile prod` | 是 | 安全组所在账号的 profile。写了 `--inventory` 时，用它过滤快照 |
| `--region ap-northeast-1` | 是 | 安全组所在区域。写了 `--inventory` 时，用它过滤快照 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS |
| `--json` | 否 | 输出 JSON |

同一个区域的不同 VPC 里可以有同名安全组。如果出现这种情况，结果会按安全组 ID 和 VPC 分开列出。

## endpoint：查 RDS、Aurora、Redis

输入数据库或 Redis 的主机名、`主机:端口`，或连接串，查出它对应的资源。

```bash
aws-radar endpoint mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com:3306 --profiles prod,staging,shared,dev
aws-radar endpoint 'redis://myredis.xxxxxx.ng.0001.apne1.cache.amazonaws.com:6379' --profiles prod,staging,shared,dev
aws-radar endpoint 'jdbc:mysql://mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com:3306/app' --profiles prod,staging,shared,dev
aws-radar endpoint mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com --inventory inventory.json
```

如果已经知道账号和区域：

```bash
aws-radar endpoint mydb.xxxxxxxxxxxx.ap-northeast-1.rds.amazonaws.com --profile prod --region ap-northeast-1
```

| 参数 | 必需 | 含义 |
| --- | --- | --- |
| 终端节点 | 是 | 可以是主机名、`host:port`、`redis://...`、`rediss://...`，或 `jdbc:mysql://...` 这类连接串。连接串里如果有特殊字符，请用引号括起来 |
| `--profiles` | 否 | 要扫描的账号。和 `--profile` 同时出现时，以 `--profile` 为准 |
| `--profile prod` | 否 | 只查这一个账号。写了 `--inventory` 时，用它过滤快照 |
| `--regions` | 否 | 要扫描的区域 |
| `--region ap-northeast-1` | 否 | 只查这一个区域。和 `--regions` 同时出现时，以 `--region` 为准。写了 `--inventory` 时，用它过滤快照 |
| `--inventory inventory.json` | 否 | 使用已导出的完整快照。写了它，就不再访问 AWS |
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

查询身份至少需要这些权限。`inventory` 导出完整快照时，也需要下面全部权限。

- `sts:GetCallerIdentity`
- `ec2:DescribeRegions`
- `ec2:DescribeNetworkInterfaces`
- `ec2:DescribeAddresses`
- `ec2:DescribeInstances`
- `ec2:DescribeSecurityGroups`
- `elasticloadbalancing:DescribeLoadBalancers`
- `elasticloadbalancing:DescribeListeners`
- `elasticloadbalancing:DescribeRules`
- `elasticloadbalancing:DescribeTargetGroups`
- `elasticloadbalancing:DescribeTargetHealth`
- `cloudfront:ListDistributions`
- `globalaccelerator:ListAccelerators`
- `globalaccelerator:ListListeners`
- `globalaccelerator:ListEndpointGroups`
- `apigateway:GET`
- `rds:DescribeDBInstances`
- `rds:DescribeDBClusters`
- `elasticache:DescribeReplicationGroups`
- `elasticache:DescribeCacheClusters`

现场查询时，部分命令只用到其中一部分权限。完整快照要把这些资源都导出来，所以导出身份需要上面全部只读权限。

中国区没有 Global Accelerator。国内只读策略去掉这三项即可，其余权限仍要保留。详见「中国区账号」。

建议单独做一个只读 profile 来跑这些命令，不要直接使用管理员账号。创建步骤见 `docs/deploy/readonly-iam.md`。

## 中国区账号

中国区使用单独的账号和凭证，区域是 `cn-north-1`、`cn-northwest-1`。北京、宁夏不提供 Global Accelerator，国内 IAM 也不能写入 `globalaccelerator` 权限。创建国内只读策略时，去掉这三项：

- `globalaccelerator:ListAccelerators`
- `globalaccelerator:ListListeners`
- `globalaccelerator:ListEndpointGroups`

国内账号里本来就不会有 Global Accelerator 资源。查 IP、实例、负载均衡、安全组、数据库时，去掉这三项不影响这些结果。海外账号如果还要查 Global Accelerator，那个账号的策略仍需保留这三项。

工具会根据账号 ARN 判断分区。国内账号导出快照，以及现场执行 `lb`、`trace` 时，会跳过 Global Accelerator，不记失败项。已经导出的快照再用 `--inventory` 查询时，不再访问 AWS。

国内账号列区域走 `cn-north-1`，查 CloudFront 走 `cn-northwest-1`。没写 `--regions` 时，也会扫描该账号已开通的国内区域。需要的话仍可显式指定：

```bash
aws-radar inventory --profiles china --regions cn-north-1,cn-northwest-1 -o snapshots/china.json
aws-radar lookup 203.0.113.10 --profiles china --regions cn-north-1,cn-northwest-1
aws-radar lookup 203.0.113.10 --profiles china
```

国内只读用户的创建步骤见 `docs/deploy/readonly-iam.md`。

## 查不到时怎么看

工具查的是此刻还挂在资源上的地址。下面这些情况会显示找不到：

- 实例停过或重建过，原来自动分配的公网 IP 已经回到 AWS 地址池
- 这个地址属于其他 AWS 账号
- 这个地址是办公室、合作方或第三方的地址
- 资源在没有扫描到的账号或区域里，或者当前凭证没有权限
- Global Accelerator、CloudFront 这类地址不会作为某个区域里的普通网卡地址出现
- 用的是旧 IP 清单。请重新执行 `inventory` 导出完整快照

AWS 公布的公网地址段只能说明一个 IP 属于 Amazon，以及大概是哪个区域、哪个服务。它不能说明这个 IP 属于哪个客户账号。要确认是不是你的资源，必须用你自己的凭证去查。

## 测试

```bash
pip install -e ".[dev]"
pytest
```
