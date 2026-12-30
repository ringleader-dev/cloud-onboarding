# Ringleader cloud onboarding

Infrastructure-as-Code you run **once, in your own cloud account**, so a Ringleader
control plane can create, manage, and tear down **workstation VMs** inside your
account: your subscription, your project, your bill, your network. It grants the
permissions those workstations need and not account admin, except through one switch
that is on by default. See
[what a workstation itself can do](#what-a-workstation-itself-can-do-in-your-cloud).

You apply a small set of assets, then hand a few identifiers back to Ringleader. You
never operate Ringleader's control plane yourself.

> Full documentation: **<https://docs.ringleader.dev/cloud-accounts/>**.

## How Ringleader authenticates: keyless, pinned to your organization

Ringleader is an OpenID Connect (OIDC) issuer. When it needs to act in your account,
it mints a short-lived, signed token whose subject is **your Ringleader organization
id** and presents it to your cloud. You configure your cloud, once, to trust:

- **Ringleader's issuer**, and
- **only the subject `org:<your-organization-id>`**.

A token minted for any other customer carries a different subject, so your cloud
refuses it. There is no shared secret and no static key to leak — the same mechanism
GitHub Actions uses to deploy into your cloud without a stored key. Revoke by removing
the federation trust, and Ringleader can no longer act in your account.

Ringleader gives you two values to start:

| Value | Example |
|---|---|
| **Issuer URL** | `https://oidc-app.ringleader.dev` |
| **Your organization id** | `0192f5bf-af83-7178-8d0a-f1c7aea06bde` (a UUID) |

Everything below is built from those two values plus your own project / subscription /
account. More on the trust model: <https://docs.ringleader.dev/cloud-accounts/keyless-access/>.

## Pick your cloud

| Cloud | Boundary | What you create | Assets |
|---|---|---|---|
| **[Google Cloud](gcp/)** | one **project** | a least-privilege **service account** + four project roles + a **Workload Identity Federation** trust | [`terraform/`](gcp/terraform/), [`gcloud/`](gcp/gcloud/) |
| **[Microsoft Azure](azure/)** | one **resource group** | an Entra app + service principal, a **custom role narrower than Contributor**, and a **federated identity credential** | [`terraform/`](azure/terraform/), [`arm/`](azure/arm/) |
| **[AWS](aws/)** | one **account** (optionally one **region**) | an **IAM OIDC provider** + a least-privilege **IAM role**, assumed keyless via `AssumeRoleWithWebIdentity` | [`terraform/`](aws/terraform/), [`cloudformation/`](aws/cloudformation/) |

Each onboarding grants Ringleader a scoped identity inside **one billing/RBAC
boundary** and nothing outside it: no `owner`/`editor` on GCP, narrower than **Contributor**
on Azure, no account admin on AWS. On all three clouds one switch, on by default, lets Ringleader
grant access inside the boundary that goes beyond its own role. See
[what a workstation itself can do](#what-a-workstation-itself-can-do-in-your-cloud). All three
are **keyless**.

Nothing you hand back is a secret: a service-account email, a workload identity
provider's resource name, an application client id, a tenant id are all public
identifiers. Naming a principal grants nothing — the authority is the short-lived token
Ringleader signs, whose subject your trust configuration pins to your organization.

**One account can serve several Ringleader organizations**, and the second one is mostly a matter
of names. Mostly, not entirely: **sharing one is not a boundary between the two organizations** on
any of the three clouds. Each landing pad grants Ringleader the authority to manage workstations
throughout its scope, and that authority is not divided per organization. Read your cloud's section
for what it does and does not separate before you decide to share; where the two must not reach
each other, give each its own account, project or resource group. Each organization gets its own issuer and subject, so the trust is never shared, but
almost every resource below takes its name from a variable that defaults to the same constant. On
Terraform a second apply that changes nothing fails on a name that is already taken. The `deploy.sh`
and `onboard.sh` routes are written to be re-runnable, so they do the opposite: they adopt what they
find and repoint it at the organization running them, which breaks the first one silently. Either
way the fix is to set the names on the second organization's first command. Read your cloud's
section before you start: [AWS](aws/README.md#serving-a-second-organization),
[Google Cloud](gcp/README.md#serving-a-second-organization),
[Azure](azure/README.md#serving-a-second-organization).

## What a workstation itself can do in your cloud

On **Azure** and **AWS** a workstation VM carries no managed identity and no instance
profile unless an administrator declares one: nothing inside it can act as a cloud
principal.

**GCP is different, and by necessity.** A GCE workstation proves its identity to
Ringleader with a Google-signed instance identity assertion, which the metadata server
issues only for a VM that has an **attached service account**. So a GCP workstation runs as
one: the account its CloudIdentity names, or, when it names none, `rl-box-noroles`, a
service account with no roles that Ringleader creates in the project. That is why the GCP
module's base grant includes `roles/iam.serviceAccountUser`, and why it asks for a project
dedicated to Ringleader workstations. When the project refuses to create that account, a
workstation runs as the project's **default compute service account** instead, so check what
that account holds (Google grants it `roles/editor` unless your organization enforces
`iam.automaticIamGrantsForDefaultServiceAccounts`). See
[`gcp/README.md`](gcp/README.md#which-service-account-each-vm-runs-as).

Letting Ringleader **create** those per-user identities and **bind roles** to them is a
separate switch, `enable_workstation_identities`, and it costs real permissions: on GCP the
power to administer project IAM, on Azure the power to create role assignments, on AWS the
power to create IAM roles under one path and attach any managed policy to them. It is **on by
default**, along with everything else: see *What is on by default* below. **On GCP and AWS it
is the one to think hardest about.** On GCP, `roles/resourcemanager.projectIamAdmin` can grant
any role in the project to any principal. On AWS, a role Ringleader may create can carry
`AdministratorAccess`. That is why this onboarding asks for a project or AWS account dedicated
to Ringleader workstations, and why you should set it to `false` in one that holds anything
else.

## Reaching your workstations

Two different things need two different kinds of connectivity — conflate them and you
get a workstation that looks healthy but nobody can use:

| | needs | provided by |
|---|---|---|
| **Bringing the workstation up** (it finishing setup and reporting `Ready`) | **egress** from the VM to the Ringleader control plane | Cloud NAT / NAT gateway — or a public IP |
| **Using the workstation** (`rl shell`, `rl tmux`, port-forwards, VS Code Web) | **inbound TCP 22** to the VM, from wherever you run `rl` | Ringleader's own rule for its workstations, a firewall or NSG rule of your own, or private connectivity |

Ringleader ships **no bastion, no proxy, and no SSH tunnel**. `rl shell` dials the
address the VM publishes on port 22, so a workstation needs a rule admitting that port.
Ringleader puts its own rule in place, described below. For your own rule on port 22 you have two
supported choices:

- **Public + restricted** — set `ssh_source_ranges` to the CIDRs your engineers connect
  from. The module opens 22 to those ranges only.
- **Private only** — leave `ssh_source_ranges` empty and reach the subnet over VPN /
  Interconnect / ExpressRoute / peering. The workstation still comes up on egress alone.

Ringleader admits TCP 22 and 2222 from any address to the workstations it creates, with a firewall
rule of its own that the `enable_egress_control` grant lets it write. So an empty
`ssh_source_ranges` does not leave those workstations closed. One with a public IP is reachable on
those ports from the internet, so give a workstation you want private no public IP. Your own rule
keeps a workstation reachable from your CIDRs when Ringleader cannot put its rule in place, in
which case the workstation reports `SSHAdmissionMissing`. Each cloud's README says what the rule is there:
[AWS](aws/README.md#reaching-your-workstations), [GCP](gcp/README.md#reaching-your-workstations),
[Azure](azure/README.md#reaching-your-workstations).

All three clouds give a workstation a public address by default, and each lets you opt out. On
**Azure** a workstation without one needs the landing pad's NAT gateway for egress. See each cloud's
README.

### A second SSH port — opened to the same people as 22

Some Ringleader workstation types run their **own SSH daemon on a secondary port** inside the
VM, while the VM's own sshd keeps 22; `rl shell` dials that port for such a workstation. Others
never use it, and for those the rule is harmless — so rather than making you find out which kind
you are running, every module **follows whatever you set for port 22**:

| Path | Set | Default |
|---|---|---|
| Terraform (all three clouds) | `secondary_ssh_source_ranges` | unset, which mirrors `ssh_source_ranges`. `[]` creates no rule |
| `gcp/gcloud/network-landing-pad.sh` | `SECONDARY_SSH_RANGES` | mirrors `SSH_RANGES`. `none` creates no rule |
| `aws/cloudformation/deploy.sh` | `SECONDARY_SSH_SOURCE_CIDR` | mirrors `SSH_SOURCE_CIDR`. `none` creates no rule |
| `azure/arm/deploy.sh` | `SECONDARY_SSH_SOURCE_CIDR` | mirrors `SSH_SOURCE_CIDR`. `none` creates no rule |

One more thing follows port 22, on GCP and Azure: a landing-pad rule admitting you to the **egress
gateway VM**. By default Ringleader writes its own rule for the ports the gateway forwards to
steered workstations, and this one admits your ranges beside it. Both Terraform modules call it
`gateway_management_source_ranges`. The GCP script calls it `GATEWAY_MANAGEMENT_RANGES`, and the
Azure `deploy.sh` calls it `GATEWAY_MANAGEMENT_SOURCE_CIDR`. All of them mirror the ranges above,
and `[]` and `none` close them. AWS needs no equivalent, because there the gateway's inbound
firewall is a security group Ringleader creates and owns.

Open nothing for 22 and these modules open nothing for 2222 either, while Ringleader's own rule
still admits both ports to its workstations. **You never supply the port number:** each asset
carries it, so it cannot drift from the port Ringleader actually dials.

The clouds differ in how narrowly the rule can be aimed. **GCP** scopes it to its own network tag
(`ringleader-secondary-ssh`), so it reaches only the workstations you tag with it. **AWS** puts it
on the workstations security group, like the rule for 22. **Azure** aims it at the whole subnet,
because an NSG attaches to the subnet and this rule names no destination inside it. The source
ranges are the only narrowing, and the rule admits the port to every VM there.

## Controlling where workstations can connect

A Ringleader workstation reaches anything your network routes, and until now nothing in a
manifest could narrow that. Ringleader can restrict it to an allowlist you declare per
workstation — a set of IP ranges and hostnames — enforced by your cloud's own firewall:
security groups on AWS, VPC firewall rules on GCP, network security groups on Azure.

Enforcing it means Ringleader has to be able to **create and maintain those firewall
objects**, which is more than the read-only network access the base onboarding used to grant.
That grant is now part of the default (`enable_egress_control`). It **restricts no outbound
traffic on its own**: until you declare an egress policy on a workstation, where a workstation may
connect does not change. Ringleader also uses it to write the rules that admit SSH to its
workstations. On Azure those rules narrow inbound traffic from outside the VNet to a workstation
with no policy; see [Azure](azure/README.md#two-nsgs-at-two-layers--and-which-one-is-yours).

Each cloud's README lists the precise actions it adds, and every module prints them back as an
output so you can check what you granted rather than take it on trust.

**One cloud asks you to choose, and two do not.** A GCP firewall rule and an Azure NSG can each
express a *deny*, so the object Ringleader compiles a policy into narrows the workstation by
itself: nothing extra to create, and nothing extra to hand back. An AWS security group cannot
express a deny at all, and EC2 **unions** the rules of every group on an interface — so beside the
landing pad's `0.0.0.0/0` egress rule a policy restricts nothing, however correct the group
Ringleader built. The AWS module therefore ships a **second, egress-less security group**, and
which of the two ids you return per workstation is the difference between an enforced policy and a
workstation that refuses to start. See
[which security group a workstation gets](aws/README.md#which-security-group-a-workstation-gets).

Each cloud has one way a correctly-built rule set can still be defeated from outside it, and each
README names its own: an egress firewall rule of yours below priority 900 on
[GCP](gcp/README.md#what-can-defeat-a-policy-here-and-the-priority-band-that-is-yours), an outbound
`Deny` added to the subnet NSG on [Azure](azure/README.md#two-nsgs-at-two-layers--and-which-one-is-yours),
and the wrong security group on [AWS](aws/README.md#which-security-group-a-workstation-gets).

Restricting egress by **hostname** rather than by address range additionally needs a small
**egress gateway** VM in your own account — one that reads the TLS SNI on 443 and the HTTP Host
on 80, checks the name against that workstation's policy, and re-resolves it itself rather than
trusting the address the box was heading for. Ringleader builds and maintains that VM for you on
all three clouds once you declare a policy naming hostnames; it is a **billed** instance, roughly
one to two extra workstations per region, and it is the one object in this whole grant that costs
money without your creating it by name. Every module reserves a subnet for it
(`create_gateway_subnet`), which costs nothing — but what happens to that subnet differs by cloud,
and it is the one handoff detail worth reading twice. **On AWS and Azure the VM goes in it**, and
you hand its id back in one of two places. One is `spec.subnet` on the `Edge`, the resource that
declares the gateway (a manifest that still says `kind: EgressGateway` is accepted). The other is
`spec.edgeSubnets` on the CloudIdentity, from which Ringleader creates the `Edge` when a workstation
first needs one, once that is turned on for your organization. A route table and a UDR attach per
subnet and replace the default route of everything in it, so a proxy sitting in a subnet it steers
would route its own egress into itself — Ringleader therefore builds no gateway VM at all until an
`Edge` has that id. **On GCP nothing goes in it and you hand it back nowhere**: the steering route there is
scoped by network tag and the proxy carries none, so it runs in the workstations' own subnet
harmlessly and `spec.subnet` is refused. The AWS and Azure modules reserve a **second** subnet
(`create_governed_subnet`) for the workstations that gateway governs; GCP does not need one, for the
same reason — a box there is governed by its network tag rather than by where it sits.

Two things follow that are worth knowing before you budget:

- **Getting the traffic to the proxy is routing, not configuration inside the box.** A
  `HTTPS_PROXY` variable is ergonomics — anyone with root can `unset` it. The enforcement is
  the cloud's own routing plus a default-deny firewall rule, which is why the grant above
  includes route and subnet writes. On GCP a route can be scoped by network tag, so a box is
  governed by carrying that tag and the workstations beside it are untouched. On AWS and Azure
  a route table attaches per subnet, so a proxy steers a whole **subnet** — which is why those
  two modules carve a second one (`create_governed_subnet`) for the workstations it governs.
  One proxy still serves many policies from that one subnet; it tells them apart by source
  address, so this is never a subnet per policy.
- **A steered subnet is governed wholesale, so put only governed workstations in it.** The
  proxy holds a rule per box and refuses a source it has no rule for, so an ungoverned
  workstation sharing a steered subnet loses its egress the moment steering lands. That is the
  whole reason for a second subnet rather than steering the landing pad's own.
- **A steered workstation stops answering on its own address, and the egress gateway restores it.**
  The steering object is a `0.0.0.0/0` route, and a default route carries the *reply* to a
  connection the box never opened as much as it carries what the box sends. So once a policy naming
  hostnames takes hold, `rl shell` and everything built on it stop working from outside the VPC,
  while egress keeps working. Nothing inside the box can undo that (a guest routing table does not
  take part in VPC routing, which is also why the box's own root cannot escape the chokepoint), so
  the management connection has to end **at the proxy**. By default the proxy forwards one port to
  each steered workstation that has a public address of its own. On Azure and GCP it takes a public
  address itself the first time it does. Ringleader writes the rule admitting those ports from any
  address:
  - On AWS it is a security group Ringleader owns.
  - On Azure it is a rule in the NSG on the proxy VM's NIC and one in the gateway subnet's NSG,
    which Azure also evaluates.
  - On GCP, which has no per-instance firewall object, it is a VPC ingress rule in your project,
    targeting only Ringleader's gateway VMs.

  On AWS and GCP the proxy keeps the caller's source address, so the workstation's own inbound rules
  still decide who may connect. On Azure it replaces the source with its own. To keep steered
  workstations off the internet, set `spec.inboundManagement: false` on the `Edge`.

  The GCP and Azure landing pads also create a rule of their own **following `ssh_source_ranges`**,
  admitting those ranges to the proxy VM. It is what admits the forwarded ports when Ringleader
  cannot write its own rule, and `gateway_management_source_ranges = []` (`none` in the scripts)
  closes it. On GCP read it as "these CIDRs may reach the proxy": from inside the VPC, or from a
  network you have joined to it, it is live on apply.
- **Put the proxy in the same zone as the workstations it serves.** Same-zone traffic is free
  on all three clouds; cross-zone is $0.01/GB, charged to the sender on GCP and to **both
  sides** on AWS and Azure. At 10 TB/month a misplaced proxy costs $100–$200, which is more
  than the VM it runs on.

### Address ranges — get them right on the FIRST apply

Every module here allocates out of `10.0.0.0/8`, and **each cloud has a block of its own** so
that onboarding more than one does not leave you holding networks that can never be joined:

| Cloud | Block | Declared as |
|---|---|---|
| AWS | `10.60.0.0/16`–`10.69.0.0/16` | `region_indexes` (Terraform), `RegionIndex` (CloudFormation) |
| Azure | `10.70.0.0/16`–`10.79.0.0/16` | `region_indexes` (Terraform), `regionIndex` (ARM) |
| GCP | `10.80.0.0/16`–`10.89.0.0/16` | `network_cidr` (Terraform), `CIDR` (`network-landing-pad.sh`) |

**On every Terraform, CloudFormation and ARM path this has no default, and that is the
mechanism.** Nothing in a fresh Terraform state or a first CloudFormation deploy says "this is
your second region", so a path that guessed would hand it the first one's range in silence — and
on AWS and Azure a second region is a second network that an inter-region link can never join
across overlapping ranges, while on GCP a subnet's range is force-new, so renumbering destroys
the subnet your workstations sit in. Those paths therefore refuse to apply until you say which
allocation this is, and the message names the answer that keeps an existing landing pad exactly
as it is.

`gcp/gcloud/network-landing-pad.sh` is the exception: it is a create-once bootstrap that cannot
renumber anything (it creates the VPC, so a second run fails on the one that exists), so it
simply **defaults** `CIDR` into GCP's block rather than refusing. If you built your landing pad
on the ranges that predate the block split, pass the ones you already have — its own header says
which.

Read your cloud's README before the first apply; the index tables there say which range each
answer produces.

## What is on by default, and how to turn it off

Onboarding grants what Ringleader needs for **every feature available today**, so adopting one
later never means a second onboarding pass and another change-approval cycle. Each row below is
turned on or off by one variable. Flow logs are off by default on every cloud, because they cost
money and grant Ringleader nothing. On AWS, emptying the VPC's default security group is off,
because it cuts the traffic of whatever carries that group. Creating EC2's spot role is also off
there, because an account holds only one. The governed subnet is off on GCP.
Everything else is on.

| | What it does | Terraform | Script | Costs money |
|---|---|---|---|---|
| **Landing-pad network** | VPC/VNet + subnet + egress + a security group / NSG | `create_network` | `CREATE_NETWORK` (AWS, Azure), `network-landing-pad.sh` (GCP) | GCP Cloud NAT, Azure NAT gateway + public IP |
| **NAT gateway** (AWS) | private route table, so an instance with no public IP has egress | `create_nat_gateway` | `CREATE_NAT_GATEWAY` | yes — hourly **and $0.045/GB** |
| **Gateway subnet** | where the egress gateway VM runs on AWS and Azure — hand its id back in the CloudIdentity's `spec.edgeSubnets`, or as `Edge.spec.subnet` on an `Edge` you declare, and no gateway is built until an `Edge` has it. On GCP a reserved range that stays empty: the VM runs in the workstations subnet and `spec.subnet` is refused | `create_gateway_subnet` | `CREATE_GATEWAY_SUBNET`, `GATEWAY_CIDR` (GCP) | the subnet, no. On AWS and Azure the gateway VM Ringleader puts in it, **yes**; on GCP nothing is placed in it, and the VM still bills — it just runs in the workstations subnet |
| **Governed subnets** | empty subnets for the workstations that gateway governs: four by default on AWS and Azure, one for each namespace that runs a gateway. **Off on GCP**, which governs by network tag instead. `additional_governed_subnets = {}` (`ADDITIONAL_GOVERNED_SUBNETS=none`) keeps only the first | `create_governed_subnet` | `CREATE_GOVERNED_SUBNET`, `GOVERNED_CIDR` (GCP) | no |
| **Egress control** | Ringleader may create and maintain the firewall objects an egress policy compiles to, the routes that steer traffic at the gateway, and the gateway VM itself | `enable_egress_control` | `EGRESS_CONTROL` | only if you declare a policy naming hostnames, which builds the gateway VM |
| **Workstation identities** | Ringleader may create per-user identities and bind roles to them | `enable_workstation_identities` | `WORKSTATION_IDENTITIES` | no |
| **Artifact storage** | Ringleader may hold artifact payloads — sealed agent-session transcripts, workflow file outputs, files a box publishes — in a bucket, container or storage account **in your own account** instead of in Ringleader's | `enable_artifact_storage`, and `artifact_storage_bucket` / `artifact_storage_account_name` to name one of yours | `ARTIFACT_STORAGE`, `ARTIFACT_STORAGE_BUCKET` / `ARTIFACT_STORAGE_ACCOUNT` | only the storage itself, and only once payloads land in it |
| **Workstation-to-workstation** (GCP) | boxes on the subnet can reach each other | `allow_internal_traffic` | `ALLOW_INTERNAL` | no |
| **Flow logs**, **off by default** | records the traffic in the network this onboarding creates, for compliance scans that expect flow logs on every network. Each cloud's README says where the records go and who can read them | `create_flow_logs` | `CREATE_FLOW_LOGS` | yes, per GB of records collected and stored |
| **Empty default security group** (AWS), **off by default** | removes every rule from the default security group of the VPC this onboarding creates. Compliance scans expect that group to allow no traffic. A workstation that names no security group carries it, so read [the AWS README](aws/README.md#optional-an-empty-default-security-group) first | `restrict_default_security_group` | `RESTRICT_DEFAULT_SECURITY_GROUP` | no |
| **Spot service-linked role** (AWS), **off by default** | creates `AWSServiceRoleForEC2Spot`, the role EC2 needs before it runs a spot instance in the account. An account holds only one, so read [the AWS README](aws/README.md#optional-spot-instances) first | `create_spot_service_linked_role` | `CREATE_SPOT_SERVICE_LINKED_ROLE` | no |

Two of these deserve a deliberate decision rather than a default:

- **`enable_workstation_identities` on GCP and AWS.** On GCP it grants
  `roles/resourcemanager.projectIamAdmin`, which can grant any role in the project to any
  principal, including `roles/owner` to itself. On AWS it lets Ringleader create IAM roles
  under one path and attach any managed policy to them, `AdministratorAccess` included. On
  either cloud a condition could cap that, but the cap would also limit what a workstation may
  be given, so the onboarding asks for a **dedicated project or AWS account** instead. In a
  shared one, set it to `false`.
- **`allow_internal_traffic` on GCP** widens rather than grants. Off, two workstations cannot
  reach each other at all and a compromised box cannot scan its neighbours. On, they can —
  matching what Azure's default NSG rules already allow.

**Artifact storage has two widths, and you pick between them by naming a bucket or not.** Leave
`artifact_storage_bucket` (Azure: `artifact_storage_account_name`) empty and Ringleader creates
and converges its own. On GCP and AWS those are confined to names beginning `ringleader-`, so the
grant reaches no bucket you already have (on AWS it can still list your buckets' names, regions
and creation dates). Name one you created and the grant narrows to object access on it, with no
ability to create, reshape or delete a bucket at all: its location, its lifecycle rules and its
encryption key stay yours. That second width is the one to take if you have a data-residency or
key-custody position to defend: set the bucket's default encryption to a key in your own KMS and
every payload lands under it, with nothing on our side to configure. On AWS that holds for a key in
the same account, and [the AWS README](aws/README.md#a-bucket-encrypted-with-a-kms-key-of-yours)
says what a stricter key policy needs.

With the switch off, payloads go to a bucket Ringleader owns, which is where they go today.
Nothing degrades and nothing fails.

**The AWS NAT gateway is worth a second look**, because it is the only default that meters
traffic: $0.045/hour plus **$0.045/GB processed**, whether or not anything uses it. Turn it off
if every workstation gets a public IP — the default — which the internet gateway already serves
for free.

Your own inbound SSH rule is the one thing that is **not** on by default and cannot be:
`ssh_source_ranges` is empty until you name the CIDRs your engineers connect from. There is no
safe default for "who may reach your machines", and `0.0.0.0/0` is a decision this module never
makes for you. The secondary SSH port then follows whatever you set for 22. Ringleader's own SSH
rule is separate from this module, as [Reaching your workstations](#reaching-your-workstations)
says.

### Already onboarded on the old defaults?

Some of these switches used to default to **off**, and others are new. Re-applying an existing
configuration creates the landing pad and widens the grant unless you say otherwise. To keep exactly
what you have today:

```hcl
create_network                = false   # or leave true if you already use this module's network
create_nat_gateway            = false   # AWS only
create_gateway_subnet         = false
create_governed_subnet        = false   # AWS and Azure; already off on GCP
enable_egress_control         = false
enable_workstation_identities = false
enable_artifact_storage       = false
allow_internal_traffic        = false   # GCP only
secondary_ssh_source_ranges   = []
gateway_management_source_ranges = []   # GCP and Azure
```

Run `terraform plan` before applying, as always. The plan is the authority on what changes.

#### A role on the Azure subscription

Your subscription may have a custom role named `Ringleader Workstation Operator Machine Types`, or your
own `role_name` followed by `Machine Types`. An earlier version of this onboarding created it so that
Ringleader could list VM sizes. Ringleader lists them without it, so you can remove it. Removing it
takes **Owner** or **User Access Administrator** on the subscription.

- **Terraform:** delete `enable_machine_type_list` and move to the current version of the module
  before you apply again. The module does not declare it, so Terraform stops with an error if your
  `module` block still sets it, even to `false`.

  - If you run `examples/standalone` from a clone of this repository, `git pull` does both. If your
    `terraform.tfvars` sets it, delete that line too.
  - If your `source` is this repository's URL, delete the argument, change the `?ref=` if the URL has
    one, and run `terraform get -update`.

  Then run `terraform apply`, which deletes the role and its assignment.
- **`deploy.sh`, or the ARM template by itself:** running the current version leaves the role in
  place, so delete it yourself. If you set `ROLE_NAME`, use `ROLE="<your ROLE_NAME> Machine Types"`
  below. Each `ROLE_NAME` you onboarded with has a role of its own, so repeat the last three commands
  for each:

  ```bash
  SUBSCRIPTION="/subscriptions/$(az account show --query id -o tsv)"
  ROLE="Ringleader Workstation Operator Machine Types"
  az role assignment delete --role "$ROLE" --scope "$SUBSCRIPTION"
  az role definition delete --name "$ROLE" --scope "$SUBSCRIPTION"
  ```

The role reads no resource in your subscription, so leaving it in place is harmless.

## What you return after applying

Each cloud's README lists the exact values. In short:

- **GCP** — service account email, project id, workload identity provider resource
  name, and (if created) subnet self-link.
- **Azure** — app client id, tenant id, subscription id, resource group, and (if
  created) subnet id.
- **AWS** — role ARN, region, and (if created) subnet id and security group id.

The subnet, region, zone, network tags and security groups go on a CloudIdentity. That is the
Ringleader object a namespace admin writes to say how the namespace's workstations run in your
account. By default a namespace member cannot set these values on a workstation. Each cloud's README
shows a CloudIdentity.

Each module also prints a **governed subnet id** where it created one. In a namespace that runs a
proxy, a namespace admin names it in the CloudIdentity for the workstations that carry an **egress
policy**. Placing a workstation in it is what puts it behind the proxy. On AWS and Azure, a
workstation with no egress policy loses its egress if it shares a subnet the proxy steers. On those
two clouds, each Ringleader namespace that runs its own proxy also needs a governed subnet of its
own. A new landing pad there has four: the first, and three more labelled `2`, `3` and `4`. Set
`additional_governed_subnets` (`ADDITIONAL_GOVERNED_SUBNETS` for `deploy.sh`) to choose the others
yourself. Terraform keys their ids by label, the Azure `deploy.sh` prints them, and CloudFormation
outputs them by slot number.

On AWS and Azure, each module also prints a **gateway subnet id** where it created one. A namespace
admin puts it on the CloudIdentity in `spec.edgeSubnets`, with the governed subnet id beside it.
Once Ringleader turns this on for your organization, it creates the `Edge`, and so the gateway VM,
from those two ids when a workstation first needs one. An admin can also declare the `Edge` by hand,
with the gateway subnet id as its `spec.subnet`. The [AWS](aws/README.md#naming-the-edges-subnets-on-a-cloudidentity) and
[Azure](azure/README.md#naming-the-edges-subnets-on-a-cloudidentity) READMEs each show an
example.

## Layout

```
README.md              <- you are here
gcp/     README.md + terraform/ + gcloud/
azure/   README.md + terraform/ + arm/
aws/     README.md + terraform/ + cloudformation/
.github/ CI: the checks below, and the guards they run
```

## Checks that run on every change

Everything here is applied by you, in your own account, so a broken template is not
something we find out about — these run on every pull request instead, and none of them
needs cloud credentials:

- **`terraform fmt -check` and `terraform validate`** on all six configurations: each
  cloud's module and the `examples/standalone` root a customer actually applies. `validate` and the
  tests below run on the newest provider each module allows, and for Azure on `azurerm` 4 too.
- **`terraform test`** for each module that ships a `tests/` directory. Providers are mocked
  and only `plan` runs, so it needs no cloud account.
- **`cfn-lint`** on the AWS CloudFormation template.
- **The template size check** (`.github/scripts/check_template_size.py`). `aws cloudformation
  deploy` refuses a template over 51,200 bytes unless you give it an S3 bucket, and `deploy.sh`
  does not. The check measures the template the way `deploy.sh` renders it, and fails above that
  size.
- **The trust-pin guard** (`.github/scripts/check_trust_pins.py`) — the one check that is
  about security rather than deployability. It covers **all six artifacts**: each cloud's
  Terraform module and the template or script beside it, since both are supported paths and
  each writes the pin in its own words. Because every customer's assertion is signed by the
  same issuer, the subject pin is the only thing standing between your account and every
  other Ringleader tenant, and its weakened form reads exactly like hardening boilerplate.

  What it reads is per cloud, because the property is spelled differently on each. On **AWS**,
  the trust policy's `StringEquals` on `sub` and `aud`. On **GCP**, two independent sites that
  neither alone confines the org: the pool provider's `attribute_condition`, and the
  `workloadIdentityUser` binding, which must name the single
  `principal://…/subject/org:<uid>` rather than the industry copy-paste
  `principalSet://…/<pool>/*`. On **Azure**, the federated credential's `subject`, which the
  platform matches byte for byte and which can only be lost by being widened, dropped or
  repointed.

  It reads past the obvious edits to the ones that leave the pin looking untouched: a
  `locals` value quietly hardcoded to some other org, a role repointed at a different policy
  document, a second statement slipped in beside the pinned one, a template parameter given a
  default, a binding pointed at a pool whose provider carries no condition, a credential
  attached to a second application. A renamed block, or any shape the guard cannot read, is a
  loud failure rather than a silent pass. Its own failure modes are tested against the real
  artifacts, so it cannot rot into passing while scanning nothing.

  What it guards is what we **ship**. It cannot see a customer's own later edits in their
  cloud account, which is a separate problem with a separate answer.
- **The published-literal guard** (`.github/scripts/check_published_literals.py`) — the other
  check that is not about deployability. A few strings here are not settings: they are one half
  of a contract whose other half is compiled into Ringleader and released separately. The
  network tag on the egress gateway VM and the secondary SSH port `rl shell` dials are both
  named in several files here, and a landing pad that names something else is a **valid**
  firewall rule that admits nobody — `terraform validate` passes, `bash -n` passes, the console
  looks right, Ringleader reports the gateway healthy, and every packet is dropped at the
  gateway's own NIC. The guard holds every site to the published value, holds the two GCP paths'
  shared defaults to each other, and checks that the rule which admits a tag is the rule that
  names it. It matters more than an ordinary constant because you apply a landing pad **once**,
  in your own account: we hold no credentials there, so a value that has shipped cannot be
  corrected by us later.

## License

[Apache License 2.0](LICENSE).
