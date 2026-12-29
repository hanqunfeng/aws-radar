# 为 aws-radar 创建只读 IAM 用户

`aws-radar` 只查询 AWS 资源，不修改任何内容。查询时建议使用单独的只读身份，不要直接使用管理员账号。

`inventory` 现在导出完整快照，需要下面列出的全部只读权限。权限范围与 README 中「需要的只读权限」一致。中国区账号见第 6 步。

当前如果已经用管理员用户登录控制台，可以按下面步骤新建只读用户。管理员用户本身继续保留，日常改 IAM、开资源、处理账单时再用。

## 1. 创建只读策略

1. 打开 [IAM 控制台](https://console.aws.amazon.com/iam/)
2. 左侧点 **策略**
3. 点 **创建策略**
4. 切到 **JSON**，把下面内容整段贴进去：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AwsRadarReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeRegions",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeAddresses",
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "cloudfront:ListDistributions",
        "globalaccelerator:ListAccelerators",
        "globalaccelerator:ListListeners",
        "globalaccelerator:ListEndpointGroups",
        "apigateway:GET",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "elasticache:DescribeReplicationGroups",
        "elasticache:DescribeCacheClusters"
      ],
      "Resource": "*"
    }
  ]
}
```

5. 点 **下一步**，策略名填 `AwsRadarReadOnly`，然后创建。

这份策略只能查询，不能改资源。权限范围与 README 中「需要的只读权限」一致。`inventory` 导出完整快照时也需要这些权限。

## 2. 新建只读用户

1. 左侧点 **IAM 用户**
2. 点 **创建用户**
3. 用户名填 `aws-radar-readonly`
4. 不要勾选「提供用户访问 AWS 管理控制台」
5. 权限选 **直接附加策略**，勾选刚建的 `AwsRadarReadOnly`
6. 创建用户

## 3. 给这个用户创建访问密钥

1. 打开用户 `aws-radar-readonly`
2. 进入 **安全凭证**
3. 点 **创建访问密钥**
4. 用途选 **命令行界面 (CLI)**
5. 保存 **Access key ID** 和 **Secret access key**。Secret 只显示一次。

## 4. 在本机配一个单独的 profile

```bash
aws configure --profile radar
```

按提示填：

- Access Key：刚创建的 Access key ID
- Secret Key：刚创建的 Secret access key
- 默认区域：可以填 `ap-northeast-1`，也可以留空
- 输出格式：填 `json`

然后确认身份已经换成只读用户：

```bash
aws sts get-caller-identity --profile radar
```

返回的 `Arn` 应类似：

```text
arn:aws:iam::111122223333:user/aws-radar-readonly
```

之后查资源时带上这个 profile：

```bash
aws-radar lookup 203.0.113.10 --profiles radar
```

## 5. 多个账号

如果有多个 AWS 账号，每个账号都要各建一个这样的只读用户，再分别配 profile，例如 `radar-prod`、`radar-staging`。

一个账号配一个 profile 就够了，不用按区域分别再建。

## 6. 中国区授权

中国区使用单独的账号，控制台和凭证都与海外账号分开。国内 IAM 控制台是 [https://console.amazonaws.cn/iam/](https://console.amazonaws.cn/iam/)。

北京、宁夏不提供 Global Accelerator。在国内 IAM 里创建策略时，如果写入 `globalaccelerator`，控制台会提示没有这个服务。国内只读策略使用下面这份 JSON，里面已经去掉 Global Accelerator 的三项权限：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AwsRadarReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeRegions",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeAddresses",
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "cloudfront:ListDistributions",
        "apigateway:GET",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "elasticache:DescribeReplicationGroups",
        "elasticache:DescribeCacheClusters"
      ],
      "Resource": "*"
    }
  ]
}
```

用户、访问密钥的创建步骤与上面相同。配置 profile 时，默认区域填 `cn-north-1` 或 `cn-northwest-1`：

```bash
aws configure --profile radar-china
```

确认身份：

```bash
aws sts get-caller-identity --profile radar-china
```

国内账号里本来就不会有 Global Accelerator 资源。查 IP、实例、负载均衡、安全组、数据库时，去掉这三项权限不影响这些结果。工具会根据账号 ARN 判断分区。国内账号会跳过 Global Accelerator，列区域走 `cn-north-1`，查 CloudFront 走 `cn-northwest-1`。没写 `--regions` 时，也会扫描已开通的国内区域。

```bash
aws-radar inventory --profiles radar-china --regions cn-north-1,cn-northwest-1 -o snapshots/china.json
aws-radar lookup 203.0.113.10 --profiles radar-china --regions cn-north-1,cn-northwest-1
aws-radar lookup 203.0.113.10 --profiles radar-china
```

海外账号如果还要查 Global Accelerator，继续使用第 1 步里带 `globalaccelerator` 的策略。
