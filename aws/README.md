# Onboarding AWS

Run this **once, in your own AWS account**, to let a Ringleader control plane create,
manage, and tear down **workstation EC2 instances** in your account — your account, your
bill, your VPC. One switch, on by default, lets Ringleader create IAM roles for workstations
to run as and attach any managed policy to them, which can reach anything in the account. So
give Ringleader an **AWS account of its own**, or turn that switch off. See
[workstation identities](#workstation-identities-need-an-account-of-their-own).

Keyless: no IAM user, no access key. Ringleader authenticates with a short-lived,
Ringleader-signed **OIDC token** whose subject is **your org id**, which your account's
IAM OIDC trust admits and no other customer's token can match. Revoke by deleting the
OIDC provider (or the role).

## What you create

| Resource | Purpose |
|---|---|
| **IAM OIDC identity provider** | trusts Ringleader's per-org issuer (`<issuer>/org/<org-id>`) with client id `<issuer>/org/<org-id>/aws` |
| **IAM role** (`ringleader-workstations`) | assumed via `sts:AssumeRoleWithWebIdentity`; trust pins **both** `aud` and `sub` to your org; permissions cover the EC2 workstation lifecycle, the SSM public-parameter read that resolves an AMI, and the on-by-default features listed below |
| _optional_ **VPC + public subnet + internet gateway + security group** | a landing pad: egress out (so a workstation can come up), inbound SSH from the CIDRs you name, and — only if you ask — a secondary SSH port |
| _optional, off by default_ **VPC flow log + CloudWatch Logs group + delivery role** | a record of all traffic in that VPC, kept for 365 days by default. See [flow logs](#optional-flow-logs-for-the-vpc) |
| _optional, off by default_ **that VPC's default security group, with every rule removed** | AWS creates the group with the VPC, and compliance scans expect it to allow no traffic. See [an empty default security group](#optional-an-empty-default-security-group) |
| _optional, off by default_ **EC2's service-linked role for spot instances** | EC2 needs it before it runs a spot instance in the account. It belongs to EC2 and grants Ringleader nothing. See [spot instances](#optional-spot-instances) |

The permissions policy's **base** is exactly these four statements — no wildcard on any action:

- thirteen named read-only actions: `ec2:DescribeInstances`, `DescribeInstanceStatus`,
  `DescribeInstanceTypes`, `DescribeInstanceTypeOfferings`, `DescribeImages`, `DescribeSubnets`,
  `DescribeSecurityGroups`, `DescribeVpcs`, `DescribeVolumes`, `DescribeVolumesModifications`,
  `DescribeNetworkInterfaces`, `DescribeTags`, `DescribeAvailabilityZones`, all on `*`
  because none of these thirteen supports resource-level scoping. `DescribeInstanceTypes` lists the
  instance types in your region, and `DescribeInstanceTypeOfferings` says which availability zones
  offer each one. Ringleader reads both so that a person creating a workstation picks an instance
  type its availability zone offers. Without the second, the list covers the whole region and can
  name a type that zone does not offer,
- `ec2:DescribeInstanceAttribute` and `ec2:DescribeSpotInstanceRequests`, two more reads, on `*` but
  **bounded to one region** via `aws:RequestedRegion` when you set `allowed_regions` /
  `AllowedRegion`. They have a statement of their own because they can return **content** rather than
  shape. With `Attribute=userData`, `DescribeInstanceAttribute` hands back an instance's whole boot
  payload from outside the box. It is granted so that what Ringleader wrote to a workstation it
  created can be read back the way an attacker would and shown to carry no bearer secret. That is the
  check Ringleader's own end-to-end test suite makes against an account onboarded from this module.
  Within the region bound it reaches only instances the role already holds `StopInstances` /
  `ModifyInstanceAttribute` / `StartInstances` over, which can **rewrite** the bytes it merely reads,
  so it widens nothing this grant did not already permit. `DescribeSpotInstanceRequests` returns spot
  requests, in which AWS defines a user-data field, and [spot instances](#optional-spot-instances)
  says what it is for. **Leave `allowed_regions` empty and there is no bound**, on these reads or on
  the mutating statement below,
- `ec2:RunInstances` / `TerminateInstances` / `StartInstances` / `StopInstances` /
  `ModifyInstanceAttribute` / `ModifyVolume` / `ModifyInstanceCpuOptions` /
  `CancelSpotInstanceRequests` / `CreateTags` / `DeleteTags`, optionally bounded to one region via
  `aws:RequestedRegion`. `ModifyInstanceAttribute` is what a machine **resize** issues on the
  stopped instance. The same API also sets user-data, and IAM has no condition key telling the two
  apart. The role already holds `RunInstances`, which can launch an instance with any user-data at
  all, so it widens nothing this grant did not already permit. `ModifyVolume` grows a workstation's
  **root volume** without replacing it, and EC2 refuses to make a volume smaller. It can also change
  a volume's type, IOPS, throughput and Multi-Attach setting, and so what the volume costs.
  `RunInstances` can already launch a volume of any type, IOPS or throughput. The role holds no
  `ec2:AttachVolume`, so a Multi-Attach volume cannot be attached to a second instance. Ringleader
  calls `ModifyVolume` when you raise a workstation's `rootVolumeGiB`, and without it EC2 refuses
  the grow. Ringleader does not call `DescribeVolumesModifications` yet. It reports a grow's state,
  including `completed`, and it is granted now so that using it later does not ask you to apply this
  again. `ModifyInstanceCpuOptions` turns **nested virtualization** on or off for an existing
  workstation, and EC2 accepts it only on a stopped instance. When you change
  `nestedVirtualization`, Ringleader stops the workstation, makes the change and starts it again.
  Without this action, EC2 refuses the change and you have to recreate the workstation. It can also
  change how many CPU cores and threads per core are active, never above the instance type's
  default. EC2 charges the same for the instance either way. The exception is Windows or SQL Server
  from a license-included image, whose license can be billed per active vCPU. `RunInstances` can
  already launch an instance with any of these CPU options. The role can also stop, terminate or
  rewrite the user-data of any instance this action reaches, so `ModifyInstanceCpuOptions` widens
  nothing this grant did not permit. `CancelSpotInstanceRequests` ends the request behind a **spot**
  workstation, and [spot instances](#optional-spot-instances) says what it reaches,
- `ssm:GetParameters` / `GetParameter` on `arn:aws:ssm:*::parameter/aws/service/*` — the
  AWS-owned public AMI parameters.

Three features that are **on by default** add statements beside those four, so a role applied on
the defaults carries eighteen, not four, and both supported paths carry the same eighteen. Each is
one variable away from off, and each is described in its own section:

- *[Egress control](#optional-egress-control)* adds five statements, covering the
  security-group, subnet and route-table writes, two reads (security-group rules and route
  tables), the Elastic-IP actions and `ec2:ModifyNetworkInterfaceAttribute`. Where AWS allows it
  they are bounded to your VPC, the one this module created or the ones you name, and to
  `allowed_regions` when you set it.
- *[Workstation identities](#workstation-identities-need-an-account-of-their-own)* adds four
  statements: `iam:PassRole` to `ec2.amazonaws.com` and the role and instance-profile actions, all
  bounded to `workstation_identity_path`; two IAM list actions on `*`; and the instance-profile
  association actions, bounded to `allowed_regions` when you set it.
- *[Artifact storage](#optional-artifact-storage-in-a-bucket-of-yours)* adds five statements on
  the default managed width, covering the S3 bucket and object actions, bounded by ARN to buckets
  named `ringleader-*`, the bucket listing, and the use of this account's KMS keys through S3 for
  those buckets. Name a bucket of your own and it adds three, bounded to that one bucket.

The `actions_granted` output is read from the same lists the policy is built from, so it is the
authority on what your role actually holds.

No IAM action is granted except by `enable_workstation_identities` /
`EnableWorkstationIdentities`, and no action anywhere is a wildcard.

## Values Ringleader gives you

| Value | Example |
|---|---|
| **Issuer URL** | `https://oidc-app.ringleader.dev` |
| **Your organization id** | `0192f5bf-af83-7178-8d0a-f1c7aea06bde` |

Everything else derives from those two:

- OIDC provider URL = `<issuer-url>/org/<org-id>`
- audience (`aud`) = `<issuer-url>/org/<org-id>/aws`
- subject (`sub`) = `org:<org-id>`

## Pick a path

Use whichever your team already runs. They create the same OIDC provider, role, and
optional network.

### CloudFormation (`aws` CLI)

```sh
cd cloudformation
ISSUER_URL=https://oidc-app.ringleader.dev \
ORG_UID=<org-id> \
REGION=us-east-1 \
REGION_INDEX=0 \
CREATE_NETWORK=true \
SSH_SOURCE_CIDR=<your.office.ip/32> \
  ./deploy.sh
```

`REGION_INDEX` is required whenever this creates a network — `0` for your first region, `1` for
the next. It is the CloudFormation half of *[A second region](#a-second-region-name-it-do-not-renumber-it)*
below, and `0` is the range this template has always created.

`deploy.sh` computes the issuer TLS thumbprint, substitutes the one condition-key
placeholder CloudFormation cannot parameterize, deploys the stack, and prints the
outputs.

### Terraform

```sh
cd terraform/examples/standalone
cp terraform.tfvars.example terraform.tfvars   # issuer + org_uid; region in TWO places
terraform init && terraform apply
terraform output handoff
```

The Terraform module derives the thumbprint automatically. The two places the region appears
are `region` and the `region_indexes` key beside it — the second is what decides the landing
pad's range, and the plan fails rather than guessing if they disagree. See
[A second region](#a-second-region-name-it-do-not-renumber-it).

## What you hand back to Ringleader

- **`target_role_arn`** → `arn:aws:iam::<account-id>:role/ringleader-workstations`
- your **region**
- if you created the landing pad: **`subnet_id`** and a **security-group id** — and there are
  **two**, one for workstations with an egress policy and one for those without. Which one a
  workstation gets is the difference between an enforced policy and a workstation that will not
  start: see [Which security group a workstation gets](#which-security-group-a-workstation-gets).
- if you reserved them: **`governed_subnet_id`**, where a workstation that carries an egress
  policy goes, and one **`additional_governed_subnet_ids`** entry for each further namespace that
  runs a proxy (see
  [One governed subnet per namespace that runs a proxy](#one-governed-subnet-per-namespace-that-runs-a-proxy))
- if you reserved it: **`gateway_subnet_id`**, where the egress gateway VM runs. It goes on the
  CloudIdentity in `spec.edgeSubnets`, beside `governed_subnet_id`, or on an `Edge` you declare
  yourself as `spec.subnet`. See
  [Naming the Edge's subnets on a CloudIdentity](#naming-the-edges-subnets-on-a-cloudidentity).
  Ringleader builds no gateway until an `Edge` has this id, because a gateway placed in the subnet
  it steers would route its own egress into itself
- if you took artifact storage: **`artifact_storage_grant`** (`managed` or `named`), which
  becomes the `Storage` object's `spec.grant`, and on the named width
  **`artifact_storage_bucket`**, which becomes its `spec.bucket`

### Setting these values on a CloudIdentity

A CloudIdentity is the Ringleader object a namespace admin writes to say how that namespace's
workstations run in your account. Its `spec.defaultProviderConfig` fills in a value a workstation
leaves out, and its `spec.overrideProviderConfig` sets a value that wins over the workstation's own.
By default a namespace member cannot set the region, subnet or security groups on a workstation, so
they go here. With no `selector`, a CloudIdentity applies to every AWS workstation in its namespace:

```yaml
apiVersion: core.ringleader.dev/v1
kind: CloudIdentity
metadata:
  name: aws
  namespace: team-a
spec:
  provider: aws
  cloudAccountRef: <your CloudAccount's name>
  defaultProviderConfig:
    aws:
      region: us-east-1
      subnetId: <subnet_id>
      securityGroupIds: [<security_group_id>]
```

`cloudAccountRef` names the CloudAccount, the Ringleader object that holds the `target_role_arn`
above.

Each workstation takes its settings from one CloudIdentity: the one with the highest `priority`
among those that select it. A workstation that carries an egress policy needs the group with no
egress rules (`inbound_only_security_group_id`). Where its namespace runs a proxy, it needs the
governed subnet too. For those workstations, write a second CloudIdentity with a higher `priority`
that selects them by a label you choose. Repeat in it every value the first one sets apart from the
subnet and the security group, because only one CloudIdentity applies:

```yaml
apiVersion: core.ringleader.dev/v1
kind: CloudIdentity
metadata:
  name: aws-governed
  namespace: team-a
spec:
  provider: aws
  cloudAccountRef: <your CloudAccount's name>
  priority: 10
  selector:
    matchLabels:
      egress: governed
  subnet: <governed_subnet_id>
  defaultProviderConfig:
    aws:
      region: us-east-1
      securityGroupIds: [<inbound_only_security_group_id>]
```

`spec.subnet` puts every workstation this CloudIdentity selects in that subnet. It also claims the
subnet for the namespace, so Ringleader refuses another namespace's workstation there. Name the
subnet in `spec.subnet` only, because Ringleader refuses a CloudIdentity that also names one in
`defaultProviderConfig` or `overrideProviderConfig`. Never name the shared `subnet_id` in
`spec.subnet`, since the claim would refuse any workstation another namespace places in it. In a
namespace that runs no proxy, set `subnetId: <subnet_id>` under `defaultProviderConfig.aws` in place
of `spec.subnet`.

A workstation labeled `egress: governed` then takes these values. One that carries an egress policy
without the label takes the first CloudIdentity's group, which permits egress. Ringleader therefore
refuses to create such a workstation, as
[Which security group a workstation gets](#which-security-group-a-workstation-gets) describes.

### Naming the Edge's subnets on a CloudIdentity

An `Edge` is the Ringleader object that declares the egress gateway VM. Ringleader can create one
when a workstation first needs it, but only once Ringleader turns that on for your organization. It
then reads the two subnets from `spec.edgeSubnets` on the CloudIdentity. Add this block under `spec`
of the first CloudIdentity above, the one named `aws` with no `selector`:

```yaml
  edgeSubnets:
    us-east-1:
      edge: <gateway_subnet_id>
      workstations: <governed_subnet_id>
```

- The key is the region your workstations run in, spelled as AWS spells it (`us-east-1`, not the zone `us-east-1a`). Add one entry per region.
- `edge` is the subnet the gateway VM runs in.
- `workstations` is the subnet the gateway steers. It is optional: leave the line out if you have no
  governed subnet. In a further namespace that runs a proxy, use that namespace's own
  `additional_governed_subnet_ids` entry instead.

Do not put the block on `aws-governed` only. Ringleader reads it from the CloudIdentity with no
`selector` when there is one, whatever the `priority` of the others. Keep `aws-governed` as it is:
its `spec.subnet` is what places a workstation in the governed subnet.

You can also declare the `Edge` yourself, and until creation on demand is turned on you must. Put the
`gateway_subnet_id` on it as `spec.subnet`.

## Reaching your workstations

| | needs | provided by |
|---|---|---|
| **Bringing the workstation up** | **egress** from the VM to the Ringleader control plane | a public IP + internet gateway (the default), or a NAT gateway |
| **Using the workstation** (`rl shell`, `rl tmux`, port-forwards, VS Code Web) | **inbound TCP 22**, from wherever you run `rl` | Ringleader's security group, a rule of your own (`ssh_source_ranges` / `SshSourceCidr`), or private connectivity |
| **Using a workstation type that runs its own SSH daemon** | additionally, **inbound on a secondary SSH port** | Ringleader's security group, or a rule of your own that follows `ssh_source_ranges` unless you override it (`secondary_ssh_source_ranges` / `SecondarySshSourceCidr`) |

A workstation gets a **public IP by default** (`providerConfig.aws.assignPublicIp`), so
the internet gateway alone gives it egress, with no NAT gateway and no hourly bill. Set
`assignPublicIp: false` for a private workstation, and create the NAT gateway
(`create_nat_gateway`) so it still has egress. Ringleader ships **no bastion and no SSH
tunnel**, so `rl shell` needs a security group rule that admits TCP 22 to the workstation.
Ringleader puts one in place itself, and you can add a rule of your own.

**Ringleader admits SSH to its own workstations.** It creates a security group of its own in the
workstation's VPC and attaches it beside the groups the workstation already carries. That group
admits TCP 22 and 2222 from any address and has no egress rule. EC2 combines the rules of every
group on a network interface, so the group opens those two ports on Ringleader's workstations and
changes nothing else. A workstation with a public IP is reachable on those ports from the internet.
One without a public IP is reachable from anywhere that can route to the VPC. The `enable_egress_control`
grant is what lets Ringleader create the group.

`ssh_source_ranges` (`SSH_SOURCE_CIDR` for `deploy.sh`) adds a rule of your own on TCP 22, to the
two workstation security groups the landing pad creates (see
[Which security group a workstation gets](#which-security-group-a-workstation-gets)). Your rule
covers every instance in those groups, not only Ringleader's workstations. It also keeps a workstation reachable
from those CIDRs when Ringleader cannot create its security group, in which case the workstation
reports `SSHAdmissionMissing`. That happens, for example, when egress control is off, or when the
workstation is in a VPC the grant does not cover. Leave `ssh_source_ranges` empty and Ringleader's
security group is the only one admitting SSH, unless a security group of your own does.

**The secondary SSH port follows port 22.** Some Ringleader workstation types run their own SSH
daemon on a second port inside the instance, while the instance's own sshd keeps 22, and
`rl shell` dials that port for such a workstation. Others never use it, and for those the rule is
harmless. So rather than making you find out which kind you are running, both paths mirror
whatever you set for 22. `secondary_ssh_source_ranges` (Terraform) and
`SECONDARY_SSH_SOURCE_CIDR` (`deploy.sh`) override it, and `[]` or `none` creates no rule of your
own for the port. Open nothing for 22 and the landing pad opens nothing for 2222 either, while
Ringleader's security group still admits both. You never supply the port number: both paths carry it.

## Optional: egress control

By default a workstation can reach anything your network routes. Ringleader can narrow that
to an allowlist you declare in the workstation manifest — a set of IP ranges and hostnames —
enforced by security groups that Ringleader creates and keeps in step with the manifest.

It is **on by default**, and granting it restricts nothing on its own: until you declare an
egress policy on a workstation, the places it can connect to do not change. The same grant
lets Ringleader create the security group that admits SSH to its workstations, described in
[Reaching your workstations](#reaching-your-workstations).

```hcl
egress_vpc_ids = []   # empty uses the VPC this module creates

# enable_egress_control = false   # to opt out
```
```bash
EGRESS_CONTROL=false ./deploy.sh   # the CloudFormation path, to opt out
```

It grants exactly these actions and no more — the objects a policy compiles to, the routing
that makes a workstation's traffic arrive at the proxy, a reserved address for the gateway,
and the reads that let Ringleader see what it wrote:

| action | why |
|---|---|
| `ec2:CreateSecurityGroup`, `ec2:DeleteSecurityGroup` | one group per distinct egress policy |
| `ec2:AuthorizeSecurityGroupEgress`, `ec2:RevokeSecurityGroupEgress` | keep that group's rules in step with the manifest |
| `ec2:AuthorizeSecurityGroupIngress`, `ec2:RevokeSecurityGroupIngress` | the egress gateway's own group, which has to admit workstation traffic |
| `ec2:UpdateSecurityGroupRuleDescriptionsIngress` | mark a rule on that group as Ringleader's own, so that it can revoke only the rules it wrote. It selects an existing rule and replaces its description text, expressing no protocol, port or address of its own: it cannot add, remove or widen a rule. Read the paragraph under this table before granting it |
| `ec2:ModifyNetworkInterfaceAttribute` | move a running workstation onto the group its policy compiled to — and clear the source/destination check on the proxy's own interface, without which AWS silently drops every packet it forwards |
| nine route-table and subnet writes (`CreateRouteTable`, `DeleteRouteTable`, `CreateRoute`, `ReplaceRoute`, `DeleteRoute`, `AssociateRouteTable`, `DisassociateRouteTable`, `CreateSubnet`, `DeleteSubnet`) | steer a workstation's traffic at the proxy. An AWS route table is **per subnet**, so steering is per subnet rather than per workstation — which is what `create_governed_subnet` below exists to give it. Not a subnet per policy: one proxy serves many policies from one subnet, telling them apart by source address |
| `ec2:DescribeSecurityGroupRules`, `ec2:DescribeRouteTables` | read back what Ringleader wrote, so a rule or route someone changed is reported rather than silently overwritten. On `*`, in a statement of their own: neither action takes resource-level scoping, so a VPC condition on them could never match |
| `ec2:AllocateAddress`, `ec2:ReleaseAddress`, `ec2:AssociateAddress`, `ec2:DisassociateAddress`, `ec2:DescribeAddresses` | for reserving one fixed public address for the gateway VM. Ringleader does not use these yet, so the gateway's public address changes when Ringleader replaces that machine. Region-bounded only: an Elastic IP is account-level and belongs to no VPC when it is allocated |

**The description write also arrives ahead of the code that uses it.**
The egress gateway's own group admits inbound management traffic on a TCP port range from
`0.0.0.0/0`, and an operator who writes that same rule by hand writes something Ringleader
cannot tell from its own. So Ringleader stamps every rule it writes with a description naming
the control plane behind it. A later build back-fills that stamp onto a rule an earlier build left
unmarked, which is what this action is for. It is granted now because a
landing pad is applied once, in your own account: an action added afterwards would cost you a
second apply.

**Bound the writes to a VPC.** With `egress_vpc_ids` set, or with `create_network = true` where the
module uses the VPC it made, the security-group, route-table, subnet and interface writes apply only
to that VPC, and to `allowed_regions` as well when you set it. Most of them carry a condition on the
VPC. The three creates (`CreateSecurityGroup`, `CreateRouteTable`, `CreateSubnet`) name the VPC as a
resource instead, in a statement of their own, because AWS's service reference lists no VPC
condition key for a create and a condition on a missing key denies. That naming the VPC keeps a
create inside it rests on the service reference too: AWS's example policies do not show a create
scoped this way. If you bring your own network and name no VPC, the only bound is `allowed_regions`,
which lets Ringleader manage security groups anywhere in those regions. With `allowed_regions` empty
too, they are bounded only by the account. The reads and the Elastic IP actions take only the region
bound, when you set one, for the reason their rows give. On the Terraform route, the `egress_scope`
output tells you which of the three you ended up with, so it is worth reading after an apply.

Ringleader compiles each distinct policy into **one** security group and attaches it to the
workstations carrying that policy. That is not just tidiness: AWS caps a network interface at
**5 security groups** and **1,000 rules**, and a region at **2,500 groups**, so a group per
workstation would not reach fleet scale.

### Which security group a workstation gets

The landing pad creates **two** security groups, and a workstation carries one of them:

| Hand back | For | Inbound | Egress |
|---|---|---|---|
| `security_group_id` / `SecurityGroupId` | a workstation with **no** `spec.egress` | SSH from your ranges | **all** |
| `inbound_only_security_group_id` / `InboundOnlySecurityGroupId` | a workstation that **declares** `spec.egress` | the same rules | **none** |

**Why two, and why not just one narrower group.** EC2 **aggregates** the rules of every
security group attached to a network interface, and a security group is **allow-only** — it
cannot express a deny. So the group Ringleader compiles your policy into can only ever *add*
to what the workstation's other groups already permit. Put it beside a group that allows
`0.0.0.0/0` and the union is `0.0.0.0/0`: the policy restricts nothing, however correct the
group Ringleader built. Put it beside a group with **no egress rules** and the union is exactly
the policy. That is the entire reason the second group exists, and why it looks, wrongly, like
a group somebody forgot to finish.

Both are needed. Strip the egress rule from the first group instead and every workstation
*without* a policy loses the egress it needs to come up at all.

Ringleader's security group, from [Reaching your workstations](#reaching-your-workstations), goes
on a workstation beside whichever of the two it carries, and uses one of the five groups a network
interface can carry by default. That group
has no egress rule either, so it does not widen a policy.

**Ringleader fails loudly rather than quietly.** Launch a workstation that declares
`spec.egress` while it carries a group permitting egress and Ringleader **refuses to create
it**, naming the offending group, rather than start a box it would have to report as enforced
while it reaches the whole internet. If you see that message, you handed back the landing-pad
id where the inbound-only one belonged.

**Do not "fix" the inbound-only group by adding an egress rule.** It has none on purpose, and
one rule of any kind there re-breaks every policy-bearing workstation in the VPC. The
CloudFormation copy carries a single placeholder rule to `127.0.0.1/32` for a mechanical
reason — CloudFormation restores AWS's own allow-all rule if the egress list is empty — and
loopback traffic never reaches the interface, so it permits nothing.

**It follows egress control.** Turn `enable_egress_control` / `EnableEgressControl` off and the
inbound-only group is not created: with no policies to compile there is nothing for it to sit
beside, and an unused group still counts against the account's 2,500-group cap. Turning egress
control back on creates it in the same apply that restores the grants.

## Room for the egress gateway

Restricting egress by **hostname** rather than by address range means the connection has to
pass something that can read the hostname off it. Ringleader runs a small **egress gateway** VM
in your account for that: it reads the TLS SNI on 443 and the HTTP Host on 80, checks the name
against that workstation's policy, and re-resolves it itself rather than trusting the address
the box was heading for. Ringleader builds and maintains that VM itself, once a workstation
declares a policy naming hostnames, and it is a **billed** instance. This is the subnet it runs
in — so reserving the range now is both what keeps you from renumbering later and what the
gateway is placed in.

`create_gateway_subnet` is on by default, taking the 241st `/24` of the VPC — `10.60.240.0/24`
in a first region, and following the VPC into whichever `/16` a later one takes. To skip it:

```hcl
create_gateway_subnet = false
```
```bash
CREATE_GATEWAY_SUBNET=false ./deploy.sh
```

It creates an **empty subnet and its route table**, neither of which AWS bills for.

**Hand its id back in `spec.edgeSubnets` on the CloudIdentity, or as `spec.subnet` on an `Edge` you
declare yourself.** It is `gateway_subnet_id` in the handoff.
[Naming the Edge's subnets on a CloudIdentity](#naming-the-edges-subnets-on-a-cloudidentity) shows
the first and says when each applies. Ringleader builds no gateway VM until an `Edge` has the id. A
route table attaches per subnet and replaces the default route of everything in it, so a proxy
sitting in a subnet it steers would route its own egress into itself and cut off every workstation
it serves. Do not use `governed_subnet_id` in its place. That one is the workstations'.

Two properties of that subnet are cost decisions rather than conveniences:

- **It is public**, routed through the internet gateway. The proxy carries a fleet's whole
  outbound volume, and internet ingress is free on every cloud — so a proxy with its own public
  address pays nothing for it. The same bytes through a NAT gateway meter at **$0.045/GB**.
- **It shares the workstations subnet's availability zone.** AWS charges cross-AZ traffic in
  **both directions** ($0.01/GB each way), so at 10 TB/month a misplaced proxy costs $200 —
  more than the instance running it.

### And a subnet for the workstations that proxy governs

`create_governed_subnet` is also on by default, taking the 15th `/20` of the VPC —
`10.60.224.0/20` in a first region. It is the subnet you put a
workstation in **once it carries an egress policy**, and placing a box there is the whole of what
makes it proxy-governed.

```hcl
create_governed_subnet = false
```
```bash
CREATE_GOVERNED_SUBNET=false ./deploy.sh
```

**Why it cannot just be the workstations subnet.** An AWS route table attaches to a *subnet*, so
the proxy steers everything in the one it is given, and it serves only the boxes it holds a policy
for — an unknown source is refused. `ringleader-workstations` is where every workstation in this
VPC goes, policy or no policy, so steering that one would take the egress of every box in it that
has none. One proxy still serves many policies from this one subnet; it tells them apart by
**source address**, so you never need a subnet per policy.

Two properties of this subnet are deliberate, and both will surprise you if you do not know them:

- **It has no route table**, and Ringleader will not take one over. It claims the subnet by
  creating its own table and associating it, and it refuses a subnet that already carries an
  association: re-associating needs `ec2:ReplaceRouteTableAssociation`, which is in no grant here,
  and nothing could put yours back afterwards. So until a proxy steers it, this subnet falls back
  to the VPC's **main** route table — which carries only the local route. **A workstation created
  in here before the proxy exists has no egress at all and will not converge.** That is the
  fail-safe direction rather than a bug: a governed box reaches the internet through its proxy or
  not at all.
- **It hands out no public IPs**, and `providerConfig.aws.assignPublicIp: false` is the posture
  this subnet is built for. Once steering lands, `0.0.0.0/0` points at the proxy's interface. That
  is also the reply path for anything dialling the workstation from outside the VPC, so an address
  of its own no longer answers. Two ways in remain. The private address answers over VPN, peering
  or Direct Connect. And by default the proxy forwards a port to a governed workstation that has a
  public IP, unless the `Edge` declares `spec.inboundManagement: false`.

It shares the workstations subnet's availability zone, for the reason the proxy's own subnet does:
AWS charges cross-AZ traffic in both directions, and every packet a governed box sends crosses to
the proxy.

### One governed subnet per namespace that runs a proxy

A proxy steers a whole subnet, so every workstation in a steered subnet should belong to the
Ringleader namespace that runs the proxy. A proxy takes the egress of any other workstation in its
subnet. So each namespace that runs its own proxy needs a governed subnet of its own.
`create_governed_subnet` makes the first. While `enable_egress_control` is on too, a new landing pad
gets three more:

| subnet | range | in a first region |
|---|---|---|
| `ringleader-governed-2` | the 9th sixteenth of the VPC | `10.60.128.0/20` |
| `ringleader-governed-3` | the 10th | `10.60.144.0/20` |
| `ringleader-governed-4` | the 11th | `10.60.160.0/20` |

A range is left out when it overlaps one you gave another subnet. All three are left out when a
sixteenth of the VPC is smaller than AWS allows a subnet to be. Terraform also leaves out a range
that overlaps a subnet already in the VPC, whoever made it.

Terraform knows its own three by range and `Name` tag, so leave those tags as the module sets them. If
something gives one of the three another `Name`, the next plan reads the subnet as somebody else's and
deletes it. Where a tool renames subnets, write the three out in `additional_governed_subnets` as
below, and the tags do not matter.

To choose them yourself, set `additional_governed_subnets`. What you set replaces the three, so keep
the ones you have in the list when you add one:

```hcl
additional_governed_subnets = {
  "2"    = "10.60.128.0/20"
  "3"    = "10.60.144.0/20"
  "4"    = "10.60.160.0/20"
  team-a = "10.60.176.0/20"
}
```
```bash
ADDITIONAL_GOVERNED_SUBNETS=2=10.60.128.0/20,3=10.60.144.0/20,4=10.60.160.0/20,team-a=10.60.176.0/20 ./deploy.sh
```

For no subnet beside the first, set it to `{}`, or to `none` for `deploy.sh`.

**On a landing pad you already applied**, Terraform adds the three on the next apply and changes
nothing else. `deploy.sh` adds none to a network that exists. It keeps the subnets the network has,
and makes more only when you list them.

Each entry becomes a subnet named `ringleader-governed-<label>`, built exactly like the governed
subnet above. The label names the subnet and keys the `additional_governed_subnet_ids` output.
Ringleader never reads the label. Name each id
as `spec.subnet` in that namespace's CloudIdentity for its workstations that carry an egress policy.
That claims the subnet for the namespace, so Ringleader refuses another namespace's workstation in
it. [Setting these values on a CloudIdentity](#setting-these-values-on-a-cloudidentity) shows one.

In a first region, the six `/20`s from `10.60.128.0/20` to `10.60.208.0/20` are free of every other
subnet here, and the workstations subnet can still grow to a `/17`. A CIDR outside the VPC, or overlapping another subnet, fails the apply. Changing an entry's
CIDR replaces its subnet, and removing an entry deletes it. AWS refuses both while an instance is
still in the subnet. Renaming a label replaces its subnet in Terraform, which is refused the same
way, and only retags it in CloudFormation.

The CloudFormation template uses no transform, so it cannot loop over a list: it has six slots, and
`deploy.sh` fills them in order. A pair's position is its slot, and a filled slot outputs
`AdditionalGovernedSubnet<n>Id`, where `<n>` is that position. Add new pairs at the end, and remove
one by leaving its place empty (`team-a=10.60.208.0/20,,team-c=10.60.176.0/20`). A run that leaves
`ADDITIONAL_GOVERNED_SUBNETS` unset keeps the subnets the stack already has, and `none` removes them
all. The template's own default is no additional subnet: `deploy.sh` is what works out the three.

### The NAT gateway

`create_nat_gateway` is on by default and is **the one thing here that costs money**:
$0.045/hour plus **$0.045/GB processed**, whether or not anything uses it. It exists so a
workstation with `assignPublicIp: false` still has egress. Turn it off if all your workstations
get public IPs, which is the default and which the internet gateway already serves for free.

`private_route_table_id` is the route table that points at it. Associate any subnet that should
reach the internet without a public IP with that table.

## Optional: artifact storage in a bucket of yours

Ringleader holds **artifact payloads** — the sealed transcript of an agent session above all,
plus workflow file outputs and files a workstation publishes. By default those bytes go to a
bucket Ringleader owns. `enable_artifact_storage` (`ARTIFACT_STORAGE` on the CloudFormation
path), **on by default**, lets them go to an S3 bucket in this account instead.

### The two widths, and how you pick

**Managed**: leave `artifact_storage_bucket` unset. Ringleader creates and converges its own
buckets, bounded by **ARN pattern** to `arn:aws:s3:::ringleader-*` and the objects in them, so its
bucket and object actions reach no bucket you already have. It can list them, as described below.

The bound is a name prefix rather than a region, for two reasons. S3 is global, so a region
condition would break a bucket you deliberately placed in another region for residency. And a
bucket has no VPC to bound it by.

The grant has no `s3:ResourceAccount` condition either. Bucket names are global, so
`ringleader-*` can match a bucket in another AWS account, and that account's bucket policy can name
this role. Ringleader refuses such a bucket itself. Every request it sends to these buckets,
except `CreateBucket` and `ListBuckets` (the `s3:ListAllMyBuckets` permission), names this account
in the `x-amz-expected-bucket-owner` header. S3 answers `Access Denied` when another account owns
the bucket.

AWS does not offer the header on `CreateBucket` or `ListBuckets`, and those two need none. A
create fails on a name another account already holds, and a listing returns only this account's
buckets. AWS does not document what value `s3:ResourceAccount` has for a bucket that does not exist
yet, so the condition could refuse bucket creation. On every other request, Ringleader's header
already makes the same check.

**Named**: set `artifact_storage_bucket` to a bucket you created. The grant is bound to that one
ARN and drops `CreateBucket`, `DeleteBucket` and every write to the bucket's versioning, tags,
lifecycle and public access block. Ringleader can read and write objects in it and cannot create or
reshape a bucket at all. Its region, its lifecycle rules and its **SSE-KMS key** stay yours, which
is what makes key custody a decision Ringleader never touches.

`s3:GetEncryptionConfiguration`, `s3:GetBucketLocation` and `s3:GetBucketVersioning` are granted
in **both** widths. They let Ringleader report the bucket's encryption, its region and its
versioning state on the `Storage` object. Without them that status can only say `unknown`.

The grant is three statements in the named width and five in the managed one. S3 checks bucket
actions such as `s3:ListBucket` against the bucket's ARN and object actions against
`<bucket>/*`, so the two sets name different resources and sit in separate statements.
`s3:ListBucket` on an object ARN deploys cleanly and is refused on every call. The third statement
in both widths is the KMS one described below. The other two are managed width only. One holds
`CreateBucket`, `DeleteBucket`, the reads and writes for a bucket's public access block, lifecycle
and tags, `PutBucketVersioning` and `ListBucketVersions`. The other holds `s3:ListAllMyBuckets`.

The provisioning actions let Ringleader configure a bucket it creates. With versioning on, S3
keeps the old versions of an object, and a lifecycle rule deletes them after a set time.
`PutBucketTagging` lets Ringleader tag a bucket with the `Storage` object it was created for, and
`GetBucketTagging` reads that tag back. That lets Ringleader tell a bucket it created from one it
did not. `ListBucketVersions` lets it check that a bucket holds no object versions or delete markers
before deleting it.

`s3:ListAllMyBuckets` lets Ringleader read the creation date of a bucket it created, so it can tell
that bucket from a new one with the same name that someone else creates after the first is deleted.
S3 reports a bucket's creation date in this listing and cannot limit the action to one bucket name.
So the action sits in a statement of its own on `*`, and it lists every bucket in the account. For
each bucket it returns the name, region and creation date, and never anything inside the bucket. It
is granted on the managed width alone, where you already let Ringleader create buckets.

The multipart actions (`AbortMultipartUpload`, `ListMultipartUploadParts`,
`ListBucketMultipartUploads`) are not extras. Any upload over the SDK's threshold becomes a
multipart upload, so a grant without them fails on a large transcript and on nothing else — the
worst shape of bug to find in production.

### A bucket encrypted with a KMS key of yours

S3 calls KMS with the caller's own permissions whenever it reads or writes an object encrypted with
a KMS key. So in **both** widths the role holds `kms:Decrypt` and `kms:GenerateDataKey` on KMS keys
in this account, under two conditions that must both hold:

- `kms:ViaService` matches `s3.*.amazonaws.com`, so the call comes through S3.
- The `aws:s3:arn` value in the encryption context S3 sends (condition key
  `kms:EncryptionContext:aws:s3:arn`) names an artifact bucket the grant covers, or an object in one.

Through this grant, the role can use a key only by asking S3, and only for those buckets.

If your key has AWS's default key policy, which lets IAM policies in this account grant access to
it, your bucket needs nothing more. Switching the bucket to another key in this account does not
need a re-apply either.

If your key's policy does not let IAM grant access, add a statement to it that allows this role
`kms:Decrypt` and `kms:GenerateDataKey` under the same two conditions. A key policy statement needs
no IAM policy behind it, so without the conditions the role could use that key directly and for any
bucket. A key in another account is not covered: using one takes that key's policy and a policy of
your own on this role.

### What is deliberately withheld

`s3:PutBucketPolicy` and every ACL write. Nothing in this onboarding may **grant** authority, and
a bucket policy is exactly that.

`s3:DeleteObjectVersion`. With versioning on, deleting an object only hides it: S3 keeps every
version, the one just deleted included, and without this action Ringleader cannot delete one. The
bucket's lifecycle rule decides when they go, and on a bucket you named that rule is yours.

### What you hand back

`artifact_storage_grant` (`managed` or `named`) becomes the `Storage` object's `spec.grant`. On
the named width `artifact_storage_bucket` becomes its `spec.bucket`; on the managed width
Ringleader names the bucket itself, so ask it what it created rather than guessing.

## Optional: flow logs for the VPC

A VPC flow log records the IP traffic in the VPC: source and destination, ports, bytes, and whether
security groups and network ACLs accepted or rejected it. Compliance scans such as AWS Security
Hub's EC2.6 check, which follows the CIS AWS Foundations Benchmark, expect a flow log on every VPC.
This onboarding can create one for the VPC it creates.

Flow logs are off by default, because they cost money and Ringleader does not use them. To turn
them on, set one variable and apply again:

```hcl
create_flow_logs = true
```

On the CloudFormation path, run `deploy.sh` with `CREATE_FLOW_LOGS=true`. Either way the apply adds
resources and changes none you already have. If you bring your own network (`create_network =
false`), the plan or the stack refuses the switch, because there is no VPC here to log.

With the switch on, you get a flow log, a log group and a delivery role:

- The flow log records all traffic in the VPC, accepted and rejected.
- The CloudWatch Logs group, `ringleader-workstations-flow-logs` unless you set
  `flow_log_group_name` (`FLOW_LOG_GROUP_NAME`), keeps the records for
  `flow_log_retention_days` (`FLOW_LOG_RETENTION_DAYS`), 365 by default. Unless its setting is
  changed, AWS Security Hub's CloudWatch.16 check fails a log group kept for less than a year. A
  group name is unique per account and region, so a second organization onboarding into the same
  one needs its own; see [Serving a second organization](#serving-a-second-organization).
- The IAM role delivers the records into that group. Only the VPC Flow Logs service can assume it,
  and only for a flow log in this account and region.

**`deploy.sh` keeps what the stack has.** A later run that sets neither `CREATE_FLOW_LOGS` nor
`FLOW_LOG_RETENTION_DAYS` leaves both as they are. Only `CREATE_FLOW_LOGS=false` turns flow logs
off.

**What it costs.** AWS bills the records as vended logs in CloudWatch Logs. In us-east-1 that is
$0.50 per GB ingested for the first 10 TB a month, and $0.03 per GB-month to store them compressed.
The volume grows with the traffic your workstations send.

**Who can read them.** Ringleader's role holds no CloudWatch Logs permission, so it can neither read
nor delete the log group. The delivery role cannot be used to reach the records either: its trust
policy admits only VPC Flow Logs, so no instance can run as it.

**What the delivery role holds.** It holds the five actions AWS documents as the minimum for
delivering flow logs to CloudWatch Logs. `logs:CreateLogGroup`, `logs:CreateLogStream`,
`logs:PutLogEvents` and `logs:DescribeLogStreams` are scoped to the one log group and its streams.
`logs:DescribeLogGroups` is granted on `*`, because IAM offers no narrower resource for it. It lists
log groups and their settings, and reads no log events.

**Turning them off again** deletes the flow log, the role, and the log group with every record in
it.

## Optional: an empty default security group

AWS gives every VPC a default security group, and it cannot be deleted. It starts out allowing all
outbound traffic, and all inbound traffic from anything else that carries the group. Compliance
scans such as AWS Security Hub's EC2.2 check, which follows the CIS AWS Foundations Benchmark,
expect that group to allow no traffic. This onboarding can remove every rule from the default group
of the VPC it creates.

This switch is off by default, because removing the rules cuts the traffic of whatever carries the
group. A workstation that names no security group carries the default group, as any EC2 instance
launched without one does, and gets its outbound traffic from it. With the rules gone, a new
workstation like that has no outbound traffic and never comes up. A running one can open no new
outbound connection, and an open SSH session into it can drop at once. Connections it already
opened last until they close or time out.

**Before you turn it on, check that nothing carries the group.** These commands list every network
interface that does. `<subnet-id>` is the `subnet_id` you handed back to Ringleader, or `SubnetId`
on the CloudFormation path. `<region>` is the region you applied in:

```sh
VPC_ID=$(aws ec2 describe-subnets --region <region> --subnet-ids <subnet-id> \
  --query 'Subnets[0].VpcId' --output text)
GROUP_ID=$(aws ec2 describe-security-groups --region <region> \
  --filters Name=vpc-id,Values="$VPC_ID" Name=group-name,Values=default \
  --query 'SecurityGroups[0].GroupId' --output text)
echo "$VPC_ID" "$GROUP_ID"
aws ec2 describe-network-interfaces --region <region> --filters Name=group-id,Values="$GROUP_ID" \
  --query 'NetworkInterfaces[].[NetworkInterfaceId,Attachment.InstanceId,Description]' --output table
```

`echo` must print two ids, one that starts with `vpc-` and one that starts with `sg-`. If either is
missing or is `None`, the subnet id or the region is wrong. The last command then lists nothing,
even when something carries the group.

If the last command lists nothing, nothing carries the group now. If it lists the instance of a
workstation, that workstation has to move off the group first. Ringleader reads a workstation's
`securityGroupIds` only when it creates the workstation. So name one of the two groups in
[Which security group a workstation gets](#which-security-group-a-workstation-gets) as
`securityGroupIds` in the CloudIdentity that selects the workstation. Then create the workstation
again. Move anything else the command lists to a security group of its own. The commands list only
what exists now, so make sure every CloudIdentity for workstations in this VPC names a security
group too.

To turn the switch on, set one variable and apply again:

```hcl
restrict_default_security_group = true
```

On the CloudFormation path, run `deploy.sh` with `RESTRICT_DEFAULT_SECURITY_GROUP=true`. If you
bring your own network (`create_network = false`), the plan or `deploy.sh` refuses the switch. There
is then no VPC here whose default group it could empty.

The two paths differ in when they empty the group:

- Terraform takes over the group and removes every rule it finds. A rule added to the group later
  is removed on the next apply. Terraform also replaces the group's tags with the module's `tags`
  variable and a `Name` of `ringleader-workstations-default`, so any other tag on the group is
  removed.
- `deploy.sh` removes the rules it finds after the stack deploys, on each run that sets the
  variable. A run without the variable leaves the group as it is, with any rule added since. Set
  the variable on every run to keep the group empty.

**Turning the switch off again does not put the rules back.** Terraform stops managing the group
and leaves it as it is. The plan shows the group as destroyed, and nothing is deleted. `deploy.sh`
never adds a rule. To get back the rules AWS created, turn the switch off first. Then add an
outbound rule for all traffic and an inbound rule for all traffic from the group itself. `$GROUP_ID`
is the `sg-` id the check above printed:

```sh
aws ec2 authorize-security-group-egress --region <region> --group-id "$GROUP_ID" \
  --ip-permissions 'IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]'
aws ec2 authorize-security-group-ingress --region <region> --group-id "$GROUP_ID" \
  --ip-permissions "IpProtocol=-1,UserIdGroupPairs=[{GroupId=$GROUP_ID}]"
```

## A second region: name it, do not renumber it

An AWS VPC is regional. A second region means a second VPC, and joining them later needs an
**inter-region Transit Gateway**, which cannot route overlapping CIDRs. Two regions on one
range can never be peered, and the fix at that point is to renumber and re-onboard — so the
allocation has to be right from the **first** apply, not fixed when you need it.

The Terraform module therefore derives the ranges rather than asking you to plan them. Name
your regions in `region_indexes`, and use the **same map in every region**:

```hcl
region_indexes = {
  "us-east-1" = 0
  "eu-west-1" = 1
}
```

The module looks up the region it is actually being applied in, so those two applies take
`10.60.0.0/16` and `10.61.0.0/16` whichever order you run them in and whichever `tfvars` file
you reach for.

**Naming them is required**, from one region onwards, whenever the module creates the landing
pad. There is no signal in a fresh Terraform state that says "this is the second region", so a
module that accepted silence would hand your second apply the first one's range without a word
— the declaration is the signal, and it costs one line:

```hcl
region_indexes = { "us-east-1" = 0 }   # index 0 is the range you already have
```

Three mistakes are then refused at plan time rather than discovered at the peering: a region
the map does not name, two regions sharing an index, and an index outside `0`–`9`. What no
module can catch is an operator who *replaces* an entry instead of adding one — Terraform
cannot read the other region's state. Keep one map, shared.

Every subnet is carved out of whichever `/16` the VPC took, so there is nothing else to keep
in step:

| index | region | `vpc_cidr` | `subnet_cidr` | `governed_subnet_cidr` | `gateway_subnet_cidr` |
|---|---|---|---|---|---|
| `0` | first | `10.60.0.0/16` | `10.60.0.0/20` | `10.60.224.0/20` | `10.60.240.0/24` |
| `1` | second | `10.61.0.0/16` | `10.61.0.0/20` | `10.61.224.0/20` | `10.61.240.0/24` |
| `2` | third | `10.62.0.0/16` | `10.62.0.0/20` | `10.62.224.0/20` | `10.62.240.0/24` |

Index `0` is what this module has always created, so an existing single-region landing pad keeps
every range it has once you name its region at `0`, and the one-line addition is the whole
migration. Indexes run `0`–`9`
(`10.60.0.0/16`–`10.69.0.0/16`). Each cloud has a block of its own — AWS `10.60`–`10.69`, Azure
`10.70`–`10.79`, GCP `10.80`–`10.89` — so onboarding all three does not overlap them either.

The two egress-control ranges sit at the top of the VPC on purpose: it keeps them together and
leaves `subnet_cidr` free to grow from a `/20` to a `/17` without colliding with either.

**Bringing your own IPAM?** Set `vpc_cidr` and the subnets follow it; `region_indexes` is then
ignored and keeping the regions distinct is yours to do. Overriding an individual subnet still
works too.

**The CloudFormation template enforces the same allocation**, through a `RegionIndex`
parameter that has no default: `aws cloudformation deploy` fails naming it until you say which
region this is, and the four CIDR parameters become overrides that derive from it when unset.
The two paths produce byte-identical ranges for the same index, so the table above is the
authority for both. An existing stack keeps every range it has by passing `RegionIndex=0`.

Ringleader's proxy VMs are regional, so each region runs its own; nothing here requires the
regions to be joined at all until you want one proxy to serve several.

### Checking the allocation without an AWS account

The module ships its allocation rules as tests, so a change to them cannot quietly renumber a
landing pad. They mock both providers and only ever `plan`, so they need no credentials:

```console
$ cd aws/terraform && terraform init && terraform test
```

## Optional: spot instances

AWS sells spare capacity as **spot instances**, at a lower price than on-demand ones, and can take one
back at short notice. Running a workstation on one needs a Ringleader version that supports it on AWS.
The permissions do not wait for that version, because you apply this onboarding once. If you do not
want spot workstations, you have nothing to do.

The role already holds two actions for spot, on both paths:

- `ec2:DescribeSpotInstanceRequests` finds a workstation's spot request and reports its state. AWS
  offers no way to limit it to particular requests. A request can carry the user data of the instance
  it launches.
- `ec2:CancelSpotInstanceRequests` ends a request. A persistent spot request stays open after its
  instance is terminated, and EC2 can launch another instance for it. So deleting a spot workstation
  has to cancel its request too.

Both are bounded to `allowed_regions` / `AllowedRegion` when you set it, like the instance actions.
Within that bound they reach **every** spot request, including ones Ringleader did not make. The
cancel has no tag condition, so that the permission can be checked before a launch, when there
is no request yet to carry a tag. Canceling a request leaves a running instance running, but nobody can
stop that instance afterwards, only terminate it. If the instance is already stopped, EC2 terminates
it. The role can already terminate any instance in the same bound.

**EC2 also needs a role of its own**, `AWSServiceRoleForEC2Spot`. The EC2 console creates it the first
time someone requests a spot instance there. A launch through the API, which is how Ringleader launches
instances, needs the role to exist first. AWS defines what the role may do, only EC2 can assume it,
and it grants Ringleader nothing. Check whether your account has it:

```sh
aws iam get-role --role-name AWSServiceRoleForEC2Spot
```

If the command reports `NoSuchEntity`, create the role in one of three ways:

- by hand: `aws iam create-service-linked-role --aws-service-name spot.amazonaws.com`
- with Terraform: `create_spot_service_linked_role = true`. The apply fails if the account already has
  the role. Setting the variable back to `false`, or `terraform destroy`, deletes the role. AWS refuses
  that while spot instances still use it. Otherwise the role is gone for everything in the account, and
  the next spot launch through the API needs it created again.
- with `deploy.sh`: `CREATE_SPOT_SERVICE_LINKED_ROLE=true`. It leaves an existing role alone and never
  deletes one.

Ringleader's role does not hold `iam:CreateServiceLinkedRole`, so creating the role stays your
decision. If your volumes or images are encrypted with a customer managed KMS key, EC2's role also
needs a grant on that key. AWS describes it in
[Service-linked role for Spot Instance requests](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/service-linked-roles-spot-instance-requests.html).

## Serving a second organization

One AWS account can hold the workstations of several Ringleader organizations. Nothing about the
trust is shared: each organization gets its own issuer URL, so the second apply creates a second
OIDC provider of its own and you never touch the first one's.

> **Sharing an account is not a boundary between the two, and nothing below makes it one.** This
> onboarding grants Ringleader the authority to manage workstations throughout the account, and
> that authority is not divided per organization. The EC2 lifecycle statement is the clearest case:
> it is granted on every instance in the account, and on the default it carries no bound at all,
> because the `aws:RequestedRegion` condition is written only when you set `allowed_regions`
> (`AllowedRegion`). So one organization's Ringleader can stop the other's workstation, rewrite its
> user data and start it again, and read that user data outright. Setting it narrows that to the
> region or regions you name and no further: both organizations are still inside them. Several
> other grants are account-wide in the same way.
>
> What this section gives you is a second apply that works: names that do not collide, and grants
> narrowed where they can be narrowed. It does not give you isolation, and an account is not where
> this product draws a tenancy boundary. **If the two organizations must not reach each other, give
> each its own account.**

What the second apply does need is its own **names**. Almost everything here takes its name from a
variable, and every one of those defaults to the same constant. Do not change the first
organization's values to make room: renaming a resource a landing pad already carries does not
migrate it, it breaks it.

> **Set the names on the second organization's FIRST command, and read this before you run it.**
> The two routes behave differently, and only one of them protects you. Terraform fails on the
> taken role name and never touches the first organization's trust, though it does not stop before
> it builds anything: the VPC, the internet gateway and the OIDC provider have no dependency on the
> role, so they are created in the same wave and the apply is half done when it stops. Clean that up
> with `terraform destroy` rather than by discarding the state, which orphans a VPC and, with
> `create_nat_gateway`, a billed NAT. `deploy.sh` gives you no error at all: `aws cloudformation
> deploy` **updates the stack named `STACK_NAME` in place**, so a second organization running it on
> the defaults rewrites the first organization's stack with its own issuer and subject. We cannot
> repair that for you.

Set these on the second and later applies:

| What | Terraform | CloudFormation (`deploy.sh`) | Why |
|---|---|---|---|
| The IAM role Ringleader assumes | `role_name` | `ROLE_NAME` | IAM role names are unique per account |
| The stack itself | n/a | `STACK_NAME` | stack names are unique per account and region |
| The flow log group, if you turn flow logs on | `flow_log_group_name` | `FLOW_LOG_GROUP_NAME` | log group names are unique per account and region |
| The VPC's address range | `region_indexes`, or `vpc_cidr` | `REGION_INDEX`, or `VPC_CIDR` | two VPCs on one range can never be peered |
| Artifact storage's bucket names, if you keep the managed width | `artifact_storage_bucket_prefix` | `ARTIFACT_STORAGE_BUCKET_PREFIX` | the managed grant is bounded by a bucket-name pattern, which is account-wide without it |

A few more things are worth knowing.

**The OIDC provider needs no override.** `aws_iam_openid_connect_provider.ringleader` is keyed by
its URL, which is `<issuer>/org/<your organization id>`, so two organizations produce two providers
without any help. Neither can be used to assume the other's role: each role's trust policy pins its
own `sub`.

**The spot service-linked role is shared.** An account holds one, so if you want Terraform to create
it, set `create_spot_service_linked_role` in one apply only, counting each region's apply too.
Running `terraform destroy` there, or setting the variable back to `false`, deletes the role for the
others too, unless spot instances still use it. `deploy.sh` leaves an existing role alone, so
`CREATE_SPOT_SERVICE_LINKED_ROLE=true` is safe on every run.

**The security groups need none either.** Their names are unique within a VPC, and each apply
creates its own VPC. The flow log delivery role needs none because it asks AWS for a unique suffix.

**Artifact storage is the grant over your DATA that is bounded by a name pattern rather than by a
scope**, which is why it needs its own answer here.
`enable_artifact_storage` is on by default and takes the *managed* width unless you name a bucket.
That width grants object read, write and delete on `arn:<partition>:s3:::ringleader-*`, so on the
default
each organization's role is permitted to reach every Ringleader-named artifact bucket in the
account, including the other organization's. Those buckets hold sealed agent-session transcripts
and workflow file outputs. Renaming anything else does not narrow it.

Three ways to narrow it, and the first is the one to reach for:

- **`artifact_storage_bucket_prefix`** (`ARTIFACT_STORAGE_BUCKET_PREFIX`), a label of your own.
  The grant then reaches only `ringleader-<label>*`, so give each organization its own label and
  neither is permitted the other's buckets. It defaults to empty, which is today's wider bound.
  It is exactly eight lowercase letters or digits, and the fixed length is the point: the bound is
  a prefix match, so `acme` would cover every `acmedev` bucket while two labels of the same length
  can never overlap. The first eight characters of your organization id are a good choice. Name the bucket in each `Storage` object
  `ringleader-<label>...` to match: Ringleader is not told the label, so a bucket named otherwise is
  one the grant cannot reach.
- **`artifact_storage_bucket`** (`ARTIFACT_STORAGE_BUCKET`) takes the narrow width instead, binding
  the grant to one bucket you created and dropping every bucket-management action.
- **`enable_artifact_storage = false`** (`ARTIFACT_STORAGE=false`) declines the grant, and
  payloads stay in a bucket Ringleader owns.

**Both organizations need a label for this to separate them, which makes it the one item here that
is not "set it on the second apply".** A label on the second alone narrows the second's grant and
leaves the first's reaching every bucket named `ringleader-*`, including the second's. And narrowing
a pad that has already applied only works if its buckets already carry its label, because the grant
stops matching anything named otherwise. So decide the labels before the first organization
onboards; retrofitting one means renaming buckets, and `Storage.spec.bucket` cannot be changed after
the object is created.

**`workstation_identity_path` is not a collision, but give each organization its own.** It is the
IAM path under which Ringleader may create, change, delete and pass workstation roles. Two
organizations left on the default share it, so either organization's grant could change or delete
the other's roles. A path of their own stops that, but it does not make the account a boundary
between them: either one may still attach a policy that reaches all of IAM, as
[workstation identities](#workstation-identities-need-an-account-of-their-own) says. It is
`workstation_identity_path` on Terraform, defaulting to `/ringleader-workstations/`, and
`WORKSTATION_IDENTITY_PATH` on `deploy.sh`, defaulting to `/ringleader/`.

## Workstations hold no AWS identity by default

A workstation runs with **no instance profile** unless a namespace admin gives it one. A workstation
cannot give itself one. Without one, nothing inside the workstation can act as any IAM principal.
Attaching one needs `iam:PassRole`, which this module grants only while
`enable_workstation_identities` is on, as it is by default (`EnableWorkstationIdentities` on the
CloudFormation path).

### Workstation identities need an account of their own

With `enable_workstation_identities` on, Ringleader's role may do more than pass a role you made.
It may also:

- create, tag and delete IAM roles and instance profiles under `workstation_identity_path` in this
  account, and add a role to an instance profile or remove it.
- attach a managed policy to one of those roles and detach it.
- list every role and instance profile in the account (`iam:ListRoles`, `iam:ListInstanceProfiles`).
  IAM does not let a policy limit these two to a path. A listing shows each role's trust policy, not
  its permissions.
- put an instance profile on an instance, running or stopped, change it and take it off, and read
  which one an instance carries. Like the mutating lifecycle actions, these reach every instance in
  the account, bounded to `allowed_regions` (`AllowedRegion`) when you set it.

Ringleader creates a workstation's role when a namespace admin declares `spec.serviceAccount` on the
CloudIdentity, unless it sets `autoCreate: false`. The admin can instead create the role by hand and
name its instance profile as `iamInstanceProfile` in the CloudIdentity's
`spec.overrideProviderConfig`. One CloudIdentity cannot do both.

**Nothing limits which managed policy is attached, `AdministratorAccess` included**, and IAM has no
condition key that limits the trust policy a new role is created with. So this switch can reach
anything in the account. That is deliberate. A permissions boundary or a list of allowed policies
would cap what a namespace admin may give a workstation, and in an account dedicated to Ringleader
the account is already the cap. It matches the other clouds, where the same switch lets Ringleader grant
any role in the project or resource group. Roles you created under the path by hand are within reach
too.

**Use an AWS account dedicated to Ringleader.** In an account that holds anything else, set
`enable_workstation_identities = false` (`WORKSTATION_IDENTITIES=false` on `deploy.sh`). Then no
workstation can run as a role at all, because `iam:PassRole` is behind the same switch.

## Notes

- **AMIs are x86-64.** The alias table (`ubuntu-24.04`, `debian-12`,
  `amazonlinux-2023`, …) resolves x86-64 AMIs, so use an x86-64 instance type (default
  `t3.medium`).
- **Both paths compute the thumbprint for you.** When the issuer's certificate chains to a CA that
  AWS trusts, AWS checks it against its own list of trusted CAs and not against the thumbprint. AWS
  uses the thumbprint only when it cannot fetch the certificate or the server requires TLS 1.3. Both
  paths read the thumbprint from the issuer's live TLS chain: `terraform` with the `tls_certificate`
  data source, `deploy.sh` with `openssl s_client`.

  **The CloudFormation template also carries a `Thumbprint` default**: Google Trust Services Root
  R1, the CA at the top of Ringleader's issuer chain. It is used only if you deploy
  `ringleader-onboarding.yaml` **by hand** without passing `Thumbprint`, because `deploy.sh` always
  passes the value it computes. If Ringleader's issuer moves to another CA that AWS trusts, the
  stale default still lets Ringleader assume the role. Pass your own value if your account policy
  needs an accurate one.

More detail: <https://docs.ringleader.dev/guides/onboard-aws/>.
