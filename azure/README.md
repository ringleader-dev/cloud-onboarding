# Onboarding Microsoft Azure

Let a Ringleader control plane run **workstation VMs** in **one of your Azure resource
groups**. It uses a **custom role narrower than built-in Contributor**, scoped to that one
resource group, and a **keyless** federation trust with no client secret.

## The model

```
Ringleader control plane
  |  signs a short-lived OIDC token:  iss = <issuer>/org/<org-id>,  sub = org:<org-id>
  |  presents it as the client assertion for your Entra app
  v
Federated Identity Credential on YOUR Entra app
  |  trusts ONLY (issuer = Ringleader's per-org issuer, subject = org:<org-id>,
  |               audience = api://AzureADTokenExchange)
  v
service principal  ->  custom role (VM / disk / NIC / public-IP / subnet-join, health read)
  v
creates / manages / deletes workstation VMs in ONE resource group
```

- **Keyless.** No client secret is created or stored, and there is no keyed alternative:
  federation is the only way Ringleader authenticates to your cloud. The federated
  credential trusts only your org's subject from Ringleader's issuer; a token minted for
  any other customer is refused (`AADSTS700211`).
- **Least privilege.** Instead of built-in **Contributor** (which can touch every
  resource type in the group), the assets define a **custom role** with only the ARM
  actions Ringleader's Azure provider performs.
- **Health reads.** `Microsoft.ResourceHealth/*/read` lets Ringleader see that Azure evicted a spot
  VM. It covers every record Azure Resource Health keeps for the resources in the group, and it
  changes nothing. The narrower `Microsoft.ResourceHealth/availabilityStatuses/read` is not enough:
  it shows that a VM went down, not that Azure evicted it. Without the wildcard, spot workstations
  still run, but Ringleader treats an eviction like any other machine that went down.

## Before you start

Ringleader gives you two values:

- **`ISSUER_URL`** — e.g. `https://oidc-app.ringleader.dev` (no trailing slash).
- **`ORG_UID`** — your Ringleader organization id, a UUID like
  `0192f5bf-af83-7178-8d0a-f1c7aea06bde`.

You also need an **existing resource group** you own (the role is scoped to it; these
assets do not create it) and rights to create an app registration in your Entra tenant.
Someone with **Contributor** or **Owner** on the subscription has to run the two registration steps
below, once per subscription.

### Register the resource providers

A resource provider is the Azure service behind a type of resource, such as `Microsoft.Compute` for
VMs. Azure refuses to create a resource until its provider is registered on the subscription.

Register these before you apply, whether you use Terraform or ARM. An ARM deployment registers only
the providers its own template names, and Ringleader creates VMs, storage accounts and identities
later. Ringleader cannot register a provider itself, because its role covers one resource group and
registration is for the whole subscription.

```bash
az login
az account set --subscription "<your subscription id>"
for ns in Microsoft.Compute Microsoft.Network Microsoft.Storage Microsoft.ManagedIdentity; do
  az provider register --namespace "$ns" --wait
done
```

You can run this even if some of them are already registered. If you turn flow logs on, add
`Microsoft.Insights` to the list.

The table names each switch as its Terraform variable, with the `deploy.sh` variable in parentheses.

| Resource provider | What needs it | When you can skip it |
|---|---|---|
| `Microsoft.Compute` | every workstation's VM and disks | never |
| `Microsoft.Network` | the landing pad, and every workstation's network interface | never |
| `Microsoft.Storage` | artifact storage, and flow logs | `enable_artifact_storage` (`ARTIFACT_STORAGE`) and `create_flow_logs` (`CREATE_FLOW_LOGS`) are both off |
| `Microsoft.ManagedIdentity` | workstation identities | `enable_workstation_identities` (`WORKSTATION_IDENTITIES`) is off |
| `Microsoft.Insights` | flow logs | `create_flow_logs` (`CREATE_FLOW_LOGS`) is off, which is the default |

### Register one subscription feature

Register **`Microsoft.Compute/UseStandardSecurityType`** on the subscription. Ringleader
creates VMs with `securityType=Standard` (Trusted Launch is incompatible with the nested
virtualization workstations rely on), and without this feature **every VM create fails** —
the trust will be perfect and no workstation will ever boot.

```bash
az feature register --namespace Microsoft.Compute --name UseStandardSecurityType
# poll until Registered (can take several minutes), then propagate:
az feature show --namespace Microsoft.Compute --name UseStandardSecurityType --query properties.state -o tsv
az provider register --namespace Microsoft.Compute
```

Also confirm your chosen region has capacity for the VM size you intend to use, or every
create returns `SkuNotAvailable`.

## Two ways to apply

| Path | Creates | Use when |
|---|---|---|
| **[Terraform](terraform/)** | app + SP + FIC + custom role + assignment (+ optional network), end to end | you manage infra as code |
| **[ARM](arm/)** | the custom role + assignment, plus the optional network landing pad (the app + SP + FIC are created with `az` first) | you prefer ARM / the portal |

The Entra **app registration** and its **federated credential** are Microsoft Graph
directory objects, not ARM resources, so an ARM template cannot create them. The ARM
path therefore creates the app + SP + FIC with `az`, then deploys the role + assignment
as a template. Terraform does the whole thing (the `azuread` provider talks to Graph
directly).

### ARM quick start (recommended for non-Terraform users)

```bash
export RG=ringleader-workstations                      # existing RG you own
export ISSUER_URL='https://oidc-app.ringleader.dev'    # Ringleader gives you this
export ORG_UID='0192f5bf-af83-7178-8d0a-f1c7aea06bde'  # ...and this
export REGION_INDEX=0                                  # which /16 this region takes
az login
cd arm
./deploy.sh
```

`REGION_INDEX` is required whenever this creates a network — `0` for your first region, `1` for
the next. It is the ARM half of *[A second region](#a-second-region-name-it-do-not-renumber-it)*
below, and `0` is the range this template has always created.

### Terraform quick start

```bash
cd terraform/examples/standalone
cp terraform.tfvars.example terraform.tfvars   # then edit
az login
terraform init && terraform apply
terraform output handoff
```

If you change `location` from the default, change the `region_indexes` key beside it too — it
is what decides the landing pad's range, and the plan fails rather than guessing if the two
disagree. See [A second region](#a-second-region-name-it-do-not-renumber-it).

## Reaching your workstations

Ringleader has **no bastion and no SSH tunnel**: `rl shell`, `rl tmux`, port-forwards,
and VS Code Web all dial the workstation on **TCP 22**. Bringing a workstation up needs
only *egress*, so one can finish setting up, report `Ready`, and still be unreachable.

On Azure a workstation gets a **public IP unless you opt out**
(`providerConfig.azure.publicIp: false`). Two things follow:

1. **No public IP and no NAT gateway → no egress → the workstation never comes up.** Azure no
   longer gives new virtual networks default outbound access, so a VM you opt out of a public IP,
   with nothing in front of it, cannot reach the Ringleader control plane. The landing pad
   (`create_network = true`) gives it a NAT gateway, fixing egress without a public IP.
2. **Ringleader admits SSH to its own workstations.** The landing pad attaches an NSG to every
   subnet it creates, and an NSG with no rules of yours still carries Azure's defaults,
   `AllowVnetInBound` and then `DenyAllInBound`, so nothing outside the VNet reaches a VM on it.
   Ringleader adds one rule to that NSG admitting TCP 22 and 2222 from any address to the
   workstations it creates, and to no other VM. A workstation with a public IP is then reachable
   from the internet on those ports. A steered one is reached through the egress gateway VM
   instead ([below](#room-for-the-egress-gateway)). One without a public IP is reachable from
   anywhere that can route to the VNet. See
   [Two NSGs, at two layers](#two-nsgs-at-two-layers--and-which-one-is-yours) for the rule itself.

`ssh_source_ranges` adds a rule of your own on TCP 22, for the CIDRs your engineers connect from:

```hcl
create_network    = true
ssh_source_ranges = ["203.0.113.0/24"]
```

Your rule covers every VM on the subnet, not only Ringleader's. It also keeps a workstation
reachable from those CIDRs when Ringleader cannot write its own rule, in which case the workstation
reports `SSHAdmissionMissing`. Leave it empty and Ringleader's rule is the only way in from outside
the VNet.

### A second SSH port — opened to the same people as 22

Some Ringleader workstation types run their **own SSH daemon on a secondary port** inside the VM,
while the VM's own sshd keeps 22, and `rl shell` dials that port for such a workstation. To open
it:

```hcl
create_network              = true
secondary_ssh_source_ranges = ["203.0.113.0/24"]
```

That adds one NSG rule, `AllowRingleaderSecondarySSHInbound`. **It covers the whole subnet.** An
NSG attaches to the subnet, and this rule names no destination inside it, so it admits the port to
every VM on the workstations subnet. The GCP module aims the same rule at a network tag. The
source ranges are the only narrowing available; give the workstations that need the port a subnet
of their own if that is too broad.

Leave `secondary_ssh_source_ranges` unset, the default, and it follows `ssh_source_ranges`: with
that empty too, **no rule is created**. Ringleader's own rule already admits the port to the
workstations it creates, so yours matters only for other VMs on the subnet, or for when Ringleader
cannot write its rule. You never supply the port number: the module carries it, so it cannot drift
from the port Ringleader dials. On the ARM path it is `SECONDARY_SSH_SOURCE_CIDR`, as
[`arm/README.md`](arm/README.md#the-optional-network-landing-pad) describes.

## Optional: workstations that run AS an identity

Ringleader can boot each workstation with a dedicated per-user managed identity and assign roles
to it. This is **on by default**; it needs the `Microsoft.ManagedIdentity` CRUD +
`assign/action` surface **and** `Microsoft.Authorization/roleAssignments/write` — which
built-in **Contributor does not have either**. Scoped to the one resource group, it is
still the power to hand out access inside that boundary.

Set `enable_workstation_identities = true` (Terraform) or run `deploy.sh` with
`WORKSTATION_IDENTITIES=1` (ARM). Left off, the feature fails closed with a `403`.

## Optional: egress control

By default a workstation can reach anything your network routes. Ringleader can narrow that
to an allowlist you declare in the workstation manifest — a set of IP ranges and hostnames —
enforced by network security groups that Ringleader creates and keeps in step with the
manifest.

It is **on by default**. Granting it restricts no outbound traffic until you declare an egress
policy on a workstation. Ringleader also uses it to write the rules that admit SSH to the
workstations it creates. On a workstation with no policy, those rules narrow inbound traffic from
outside the VNet to TCP 22 and 2222, as
[Two NSGs, at two layers](#two-nsgs-at-two-layers--and-which-one-is-yours) describes. To opt out:

```hcl
enable_egress_control = false
```
```bash
EGRESS_CONTROL=0 ./deploy.sh    # the ARM path
```

It adds twenty-three actions to the custom role, still scoped to your one resource group:

| action | why |
|---|---|
| `Microsoft.Network/networkSecurityGroups/read` / `write` / `delete` | one NSG per distinct egress policy |
| `.../networkSecurityGroups/securityRules/read` / `write` / `delete` | keep that NSG's rules in step with the manifest |
| `Microsoft.Network/networkSecurityGroups/join/action` | attach the NSG to a workstation's NIC — the one people forget |
| `Microsoft.Network/applicationSecurityGroups/read` / `write` / `delete`, plus `joinIpConfiguration/action` and `joinNetworkSecurityRule/action` | the group Ringleader creates and puts each workstation's NIC in. The inbound SSH rule it writes in your subnet NSG names that group, so one rule stays right as workstations come and go. The two `join` actions are the ones people forget: read, write and delete grant neither. Ringleader also collects the group, so nothing here declares one. `listIpConfigurations/action` is deliberately **not** granted: Azure refuses to delete a group an interface still uses and names those interfaces in the refusal, so collecting one needs no membership read |
| `Microsoft.Network/routeTables/*` (with `routes/*` and `join/action`) | steer a workstation's traffic at the egress gateway when a policy names hostnames |
| `Microsoft.Network/virtualNetworks/subnets/write` / `delete` | an Azure route table attaches **per subnet**, so steering is per subnet rather than per workstation — which is what `create_governed_subnet` below exists to give it — and a route table Ringleader creates, it must also be able to detach and collect. Not a subnet per policy: one gateway serves many policies from one subnet, telling them apart by source address |
| `Microsoft.Network/natGateways/read` | see whether a subnet already has an outbound path before giving a machine a public address of its own |
| `Microsoft.Resources/subscriptions/resourcegroups/resources/read` | the odd one out, and the reason it is called out below |

**The last row is not a networking action, and a least-privilege role that omits it fails in a
way that costs money rather than erroring.** The sweep that collects a leaked egress gateway
lists the resource group's generic `resources` collection rather than a typed per-provider one,
so it needs a `Microsoft.Resources` action where everything else it does is `Microsoft.Compute`
or `Microsoft.Network`. Built-in **Contributor** covers it, so a deployment using Contributor
never sees this; a hand-rolled role can hold all twenty-two networking actions above and still be
refused here. And the refusal is not a partial listing — the sweep collects **nothing**,
including the VM it did not need this action to see, so what is left behind is a running gateway
VM — and, if it had taken one, a billed public IP.

Ringleader compiles each distinct policy into **one** NSG and attaches it to the NICs of the
workstations carrying that policy. That matters here: Azure caps an NSG at **1,000 rules** and
will not raise it, so a rule set per workstation would not reach fleet scale.

Note the difference from the inbound rules elsewhere in this module: those attach to the
**subnet**, so they reach every VM on it. Egress policies attach to the **NIC**, so they are
genuinely per workstation.

### Two NSGs, at two layers — and which one is yours

Ringleader creates each workstation with a network security group on its NIC, so a workstation on
one of this module's subnets carries **two** of them, and they are not interchangeable:

| layer | object | written by | decides |
|---|---|---|---|
| subnet | `ringleader-workstations-nsg`, from this module | **you**, plus one rule of Ringleader's | inbound: who may reach the workstation |
| NIC, with a policy | one NSG per distinct egress policy | **Ringleader** | outbound: where the workstation may connect |
| NIC, without a policy | one NSG of Ringleader's, shared by those workstations | **Ringleader** | inbound from outside the VNet: only TCP 22 and 2222 |

Azure evaluates both and **both must allow**. Four consequences, all worth having before the
first policy:

- **Keep your inbound rules on the subnet NSG, and know what the NIC layer adds.** A new NSG ends
  in `DenyAllInBound`, so a NIC NSG with no inbound allow would cut SSH from outside the VNet, and
  the workstation would come up unreachable without saying why. Every NIC NSG Ringleader writes
  therefore carries an inbound allow. On a workstation with an egress policy it admits all inbound
  traffic, so the subnet NSG alone decides who gets in. On a workstation with no policy it admits
  only TCP 22 and 2222, and the group has no outbound rule. Such a workstation takes no other port
  from outside the VNet, even one your subnet NSG opens. Neither group admits anything the subnet
  NSG refuses, because both layers have to agree.
- **A NIC NSG of your own is replaced, not merged.** A NIC carries at most one NSG. A namespace
  admin can supply a workstation's interface as `networkInterfaceId`, on that workstation or on a
  CloudIdentity that selects only it. If you narrowed inbound on that interface's NSG, Ringleader
  replaces the group when it creates the workstation, whether or not the workstation declares
  `spec.egress`. With a policy, the replacement admits all inbound, so the subnet's rules
  decide on their own, which **widens** inbound. Without one, it admits only TCP 22 and 2222 from
  outside the VNet. Move those rules onto the subnet NSG first. Ringleader adds a rule there, but
  never edits or deletes one you wrote.
- **Leave priorities 3000 to 3999 free in the subnet NSG.** Ringleader adds one inbound allow rule
  of its own there, at the lowest free priority in that range, so its workstations are reachable
  without you widening the group. The rule admits TCP 22 and 2222 from any address. Its
  destination is an application security group that Ringleader creates in your resource group and
  puts each of its workstations' NICs in. A VM in the subnet that Ringleader did not create is
  therefore as closed as your own rules leave it. The workstation reports `SSHAdmissionMissing`
  when Ringleader cannot write the rule. That happens, for example, when every priority in the
  range holds a rule of yours, or when the subnet's NSG is in a resource group the role does not
  cover. The workstation is then reachable only if your own rules admit it.
- **Do not add an outbound `Deny` to the subnet NSG.** It cannot make a policy tighter — the NIC
  NSG already denies everything the policy does not list — but it can make one *break*, by
  blocking a destination the policy allows. The failure looks like Ringleader ignoring your
  allowlist.

Unlike AWS, there is nothing extra to create or hand back: an Azure NSG expresses `Deny` directly,
so the compiled group narrows the workstation on its own. (An AWS security group cannot, which is
why that module ships a second, egress-less group and asks you to pick one per workstation.)

## Room for the egress gateway

Restricting egress by **hostname** (rather than by IP range) needs the connection read by
something that can see the hostname on it, and no cloud offers that per workstation — so
Ringleader runs a small **egress gateway** VM in your resource group. It builds and maintains
that VM itself, once a workstation declares a policy naming hostnames, and it is a **billed**
instance. Reserving its address range now is what keeps you from renumbering later:

It is on by default, taking the 241st `/24` of the VNet — `10.70.240.0/24` in a first region,
and following the VNet into whichever `/16` a later one takes. To skip it:

```hcl
create_gateway_subnet = false
```
```bash
CREATE_GATEWAY_SUBNET=false ./deploy.sh
```

It creates an **empty subnet and its NSG**, and Azure bills for neither. **The subnet is
associated with the landing pad's NAT gateway, and that is what the gateway VM's egress rests
on**: the VM has no public address until it first forwards a port to a steered workstation
(below), so without that association it would boot and reach nothing.

**A public address does not move its traffic off the NAT gateway.** Azure's NAT gateway takes
precedence over an instance-level public IP for outbound — measured, not inferred: a VM in this
subnet holding its own static address still egressed from the NAT gateway's. So the gateway's
public address carries inbound connections only, and changes neither the NAT gateway's per-GB
processing charge nor the source address your upstreams see. (On GCP it is the
other way round: an external address there bypasses Cloud NAT, which is why that cloud's README
prices the two against each other.)

**The NSG matters, and its first rule matters more.** Azure's default security rules are rules
*inside* a group, so a bare subnet is not "closed by default": it is unfiltered. That matters
whenever the gateway does carry a public address, and it costs nothing when it does not. But the
group cannot be an *empty* one. `AllowVnetInBound` allows the VNet **to a VNet destination**, and a
packet steered to the proxy still carries the **public** address the workstation was reaching,
because a route's next hop does not rewrite the destination. An empty group would drop exactly the
traffic the proxy exists to carry, while the gateway went on reporting healthy. So the group's
first rule allows the VNet inbound to **any** destination, which is the same rule Ringleader writes
in the NSG on the gateway VM's NIC. Both layers must say it, and the outer one decides. Outbound is
untouched.

**A steered workstation is reached through the gateway VM.** A workstation an egress policy steers
stops answering on its own address from outside the VNet, because the steering route is `0.0.0.0/0`
and a default route also carries the *reply* to a connection the box never opened. So by default the
gateway VM forwards one port to each steered workstation that has a public IP of its own. It takes a
public IP the first time it does. Azure evaluates this subnet's NSG before the NSG on the gateway
VM's NIC, and both must allow. Ringleader writes a rule in each that admits the forwarded ports from
any address. In this group the rule's destination is an application security group holding only
Ringleader's gateway VMs. The gateway replaces a forwarded connection's source address with its own
VNet address, so the steered workstation's NSG sees the gateway rather than the caller. The
workstation's SSH daemon still authenticates every session.

**Leave priorities 3000 to 3999 free in this NSG too.** Ringleader writes its rule at the lowest
free priority in that range. It never edits or deletes a rule you wrote.

**The group's second rule, `allow-management-inbound`, follows `ssh_source_ranges`.** It admits TCP
22 and 30000-32767 from those ranges, and you do not supply the ports. When Ringleader cannot write
its own rule in this group, this one is what admits forwarded connections, and only from the ranges
you named. To close it, set `gateway_management_source_ranges = []` (Terraform) or
`GATEWAY_MANAGEMENT_SOURCE_CIDR=none` (`deploy.sh`).

**To keep steered workstations off the internet, declare it on the gateway.** Closing
`allow-management-inbound` does not remove Ringleader's own rule. Set `spec.inboundManagement:
false` on the `Edge` instead. The gateway VM then forwards no ports, and a steered
workstation is reachable only from inside the VNet or a network joined to it. To keep the gateway VM
from taking a public address at all, declare it before the gateway first forwards a port. A gateway
VM keeps an address it already holds until it is rebuilt.

**Hand its id back in `spec.edgeSubnets` on the CloudIdentity, or as `spec.subnet` on an `Edge` you
declare yourself.** It is `gateway_subnet_id` in the handoff.
[Naming the Edge's subnets on a CloudIdentity](#naming-the-edges-subnets-on-a-cloudidentity) shows
the first and says when each applies. Ringleader builds no gateway VM until an `Edge` has the id. A
route table attaches per subnet and replaces the default route of everything in it, so a proxy
sitting in a subnet it steers would route its own egress into itself and cut off every workstation
it serves. Do not use `governed_subnet_id` in its place. That one is the workstations'.

**Pin the proxy and the workstations it serves to the same availability zone.** Azure charges
cross-zone traffic in **both directions** ($0.01/GB each way), so at 10 TB/month a misplaced
proxy costs $200 — more than the `Standard_D2as_v5` it runs on. Same-zone traffic is free.

### And a subnet for the workstations that proxy governs

`create_governed_subnet` is also on by default, taking the 15th `/20` of the VNet —
`10.70.224.0/20` in a first region. It is the subnet you put a
workstation in **once it carries an egress policy**, and placing a box there is the whole of what
makes it proxy-governed.

```hcl
create_governed_subnet = false
```
```bash
CREATE_GOVERNED_SUBNET=false ./deploy.sh
```

**Why it cannot just be the workstations subnet.** A route table (a UDR with a virtual-appliance
next hop) attaches to a *subnet*, so the proxy steers everything in the one it is given, and it
serves only the boxes it holds a policy for — an unknown source is refused. The `workstations`
subnet is where every workstation in this VNet goes, policy or no policy, so steering that one
would take the egress of every box in it that has none. One proxy still serves many policies from
this one subnet; it tells them apart by **source address**, so you never need a subnet per policy.

What it gets and what it deliberately does not:

- **The same NSG as the workstations subnet.** An NSG is what makes Azure's defaults apply at
  all, and its `DenyAllInBound` is what closes the box to the internet; Ringleader ships no
  bastion, so the SSH rule in that same group is what lets you reach a governed workstation.
  Without the group there is neither. The NSG narrows inbound only — `AllowInternetOutBound` at 65001
  is untouched — so attaching it grants the box no egress of its own.
- **No route table.** Ringleader claims the subnet by putting its own UDR on it and declines one
  that already references a route table. It *could* put yours back, unlike AWS where the
  permission to re-associate does not exist at all — it declines for the same fail-safe reason, so
  you learn one rule across both clouds.
- **No NAT gateway**, unlike the workstations and gateway subnets. A governed box's egress is the
  proxy's job; attaching one would hand every box in here an unpoliced path to the internet for the
  whole window before steering lands, and the UDR overrides it the moment it does. A box with its
  own public IP still has Azure's own outbound until then — that is Azure's behaviour, not something
  this module can remove, and it is a reason to create governed workstations with
  `providerConfig.azure.publicIp: false`. A governed workstation without a public IP is reachable
  only from inside the VNet or a network joined to it. One with a public IP is reached from outside
  through a port the gateway VM forwards to it, unless the `Edge` declares `spec.inboundManagement:
  false`.
- **Azure's implicit default outbound access turned off**, which is the half Azure *does* let the
  module remove. Without it a workstation in here with no public IP would still reach the internet
  through Azure's own SNAT — an unpoliced path that survives withholding the NAT gateway, and the
  one thing that would leave this subnet less fail-safe than its AWS twin. **Azure fixes this at
  subnet creation**: turning it off later replaces the subnet, so it has to be right on the first
  apply.

### One governed subnet per namespace that runs a proxy

A proxy steers a whole subnet, so every workstation in a steered subnet should belong to the
Ringleader namespace that runs the proxy. A proxy takes the egress of any other workstation in its
subnet. So each namespace that runs its own proxy needs a governed subnet of its own.
`create_governed_subnet` makes the first. While `enable_egress_control` is on too, a new landing pad
gets three more:

| subnet | range | in a first region |
|---|---|---|
| `governed-2` | the 9th sixteenth of the VNet | `10.70.128.0/20` |
| `governed-3` | the 10th | `10.70.144.0/20` |
| `governed-4` | the 11th | `10.70.160.0/20` |

A range is left out when it overlaps one you gave another subnet. All three are left out when a
sixteenth of the VNet is smaller than Azure allows a subnet to be. Terraform also leaves out a range
that overlaps a subnet already in the VNet, whoever made it.

To choose them yourself, set `additional_governed_subnets`. What you set replaces the three, so keep
the ones you have in the list when you add one:

```hcl
additional_governed_subnets = {
  "2"    = "10.70.128.0/20"
  "3"    = "10.70.144.0/20"
  "4"    = "10.70.160.0/20"
  team-a = "10.70.176.0/20"
}
```
```bash
ADDITIONAL_GOVERNED_SUBNETS=2=10.70.128.0/20,3=10.70.144.0/20,4=10.70.160.0/20,team-a=10.70.176.0/20 ./deploy.sh
```

For no subnet beside the first, set it to `{}`, or to `none` for `deploy.sh`.

**On a landing pad you already applied**, Terraform adds the three on the next apply and changes
nothing else. `deploy.sh` adds none to a network that exists. It keeps the subnets the network has,
and makes more only when you list them.

Each entry becomes a subnet named `governed-<label>`, built exactly like the governed subnet above.
The label names the subnet and keys the `additional_governed_subnet_ids` output. Ringleader never
reads the label. Name each id as `spec.subnet`
in that namespace's CloudIdentity for its workstations that carry an egress policy. That claims the
subnet for the namespace, so Ringleader refuses another namespace's workstation in it.
[Setting these values on a CloudIdentity](#setting-these-values-on-a-cloudidentity) shows one.

In a first region, the six `/20`s from `10.70.128.0/20` to `10.70.208.0/20` are free of every other
subnet here, and the workstations subnet still has room to grow. A prefix outside the VNet, or overlapping another subnet, fails the deployment. Changing an entry's
prefix changes the subnet in place, and removing an entry deletes it. Azure refuses both while
anything is deployed in the subnet. Renaming a label replaces its subnet, which is refused the same
way.

The ARM path deploys the VNet's subnets as one list. When you set `ADDITIONAL_GOVERNED_SUBNETS`, it is
the whole set: a pair left out of it deletes its subnet, and `none` deletes them all. Leave it unset
and `deploy.sh` reads the `governed-<label>` subnets the VNet has and keeps them. Any other subnet
you added to this VNet is not in the list, so a `deploy.sh` run deletes it. The template's own default
is no additional subnet: `deploy.sh` is what works out the three.

## Optional: artifact storage in a storage account of yours

Ringleader holds **artifact payloads** — the sealed transcript of an agent session above all,
plus workflow file outputs and files a workstation publishes. By default those bytes go to a
bucket Ringleader owns. `enable_artifact_storage` (`ARTIFACT_STORAGE` on the ARM path), **on by
default**, lets them go to a storage account in this resource group instead.

### Entra ID, never an account key

This is the only switch here that adds **`dataActions`** to the custom role: the four blob
actions `read`, `write`, `delete` and `add`. Access is therefore by Entra ID. It takes one of two
forms: a short-lived token, as for every other action Ringleader takes in your subscription, or a
shared access signature (SAS) signed with a user delegation key, described below.

`Microsoft.Storage/storageAccounts/listKeys/action` and `listAccountSas/action` are **not**
granted, and that is a decision rather than an omission. An account key is a long-lived static
credential with full data-plane access; handing one over would undo the keyless property this
whole onboarding is built on. If you are comparing this role against a hand-written one, that is
the line to check.

`Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action` is granted in
both widths. It lets Ringleader request a user delegation key, which signs a SAS. With it,
Ringleader can give one of its own processes a SAS for a single container instead of its Entra
token. The key can only be requested with an Entra token, and it lasts at most seven days. A SAS
signed with it grants no more than Ringleader's own permissions, which this role limits to the four
blob actions above.

Removing the role assignment revokes every SAS signed this way. Azure Storage caches role
assignments and keys, so an existing SAS can keep working for a while. Revoking the account's user
delegation keys is the quickest way to stop it, though doing so also stops every other user
delegation SAS on that account.

### The two widths, and what "named" does and does not narrow

**Managed** — leave `artifact_storage_account_name` unset. Ringleader creates and converges the
storage account and its containers, so their names, layout and lifecycle rules can change without
you re-applying anything.

The managed width also grants `managementPolicies/read` and `managementPolicies/write` on every
storage account in this resource group. An account's lifecycle management policy holds rules such
as how long to keep previous versions of a blob, so Ringleader can limit how long an account it
created keeps them.

**Named** — set it to an account you created. Every account and container **write** and
**delete** is dropped: Ringleader may put blobs in containers you made and may neither create,
reshape nor delete an account or a container. Its location, its lifecycle rules and its
customer-managed key stay yours.

In both widths, `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/deleteBlobVersion/action`
is not granted. With versioning on, deleting a blob turns it into a previous version, and without
this action Ringleader cannot delete one. The lifecycle management policy decides when they go, and
on the named width that policy is yours.

Read the bound carefully, because Azure differs from the other two clouds here. The custom role
is scoped to **this resource group**, as every other action in it is, and Azure offers no
name-prefix condition on these control-plane actions. So naming an account narrows what
Ringleader may **do** — not which account it may reach. If you need the reach narrowed too, put
the storage account in a resource group of its own. This module's boundary is one resource group
and it does not pretend otherwise.

### What you hand back

`artifact_storage_grant` (`managed` or `named`) becomes the `Storage` object's `spec.grant`. On
the named width, hand back `artifact_storage_account_name` **and** the container Ringleader should
write to; on the managed width Ringleader creates both itself, so ask it what it created rather
than guessing.

## Optional: flow logs for the VNet

Virtual network flow logs record the traffic through the VNet: source and destination, ports, bytes,
and whether a network security group allowed it. Compliance scans such as Azure Policy's *Audit
flow logs configuration for every virtual network* expect flow logs on every virtual network. This
onboarding can create them for the VNet it creates. They are VNet flow logs, not NSG flow logs:
Azure stopped accepting new NSG flow logs on June 30, 2025, and retires the rest on September 30,
2027.

Flow logs are off by default, because they cost money and Ringleader does not use them. To turn
them on, set one variable and apply again:

```hcl
create_flow_logs = true
```

On the ARM path, run `deploy.sh` with `CREATE_FLOW_LOGS=true`. If you bring your own network
(`create_network = false`), both paths refuse the switch, because there is no VNet here to log.

For a landing pad that has never recorded flow logs, the apply adds resources and changes none you
already have. **If this landing pad already records flow logs, one thing changes**: that storage
account's network rules, which are described below. Read *Reading the records* before you apply,
because anything of yours that reads a record from outside Azure stops being able to until you list
the address it reads from.

With the switch on, you get a storage account and a flow log:

- The storage account is named `flowlogs` plus a suffix derived from the VNet's id, and is in the
  VNet's region. Its firewall denies every network except the addresses you list and Azure trusted
  services, which is the exception Network Watcher writes through. An authenticated caller from an
  address you have not listed is denied like anyone else. Blob data was already closed to anonymous
  callers and stays closed.
- The flow log is on your region's Network Watcher. It writes the VNet's traffic into that account
  and deletes each record after `flow_log_retention_days` (`FLOW_LOG_RETENTION_DAYS`), 365 by
  default.

Both go in the Network Watcher's resource group, not in the one you onboard. Ringleader's custom
role is scoped to the resource group you onboard. With `enable_artifact_storage` on, which is the
default, it can read and delete every blob there, and on the default settings delete the storage
accounts too. The Network Watcher's resource group is outside that scope, so Ringleader can neither
read nor delete the records. Azure requires a flow log to be in its Network Watcher's resource group
too. Both paths refuse a Network Watcher's resource group that is the one you onboard.

Before you apply, check that your region has a Network Watcher and that you can create resources in
its resource group:

- Azure enables a Network Watcher in a region when a VNet is first created there, unless the
  subscription opted out. Azure's automatic watcher is usually named `NetworkWatcher_<region>`, in
  `NetworkWatcherRG`, which is what both paths look for. A watcher created with the Azure CLI is
  named `<region>-watcher` instead, and `az network watcher list` shows yours. If yours differs, set
  `network_watcher_name` and `network_watcher_resource_group_name` (`NETWORK_WATCHER_NAME` and
  `NETWORK_WATCHER_RG`). If there is no watcher, the apply or `deploy.sh` stops and names the one it
  looked for.
- If this apply creates the first VNet in the region, the watcher does not exist until the VNet
  does. The Terraform module reads the watcher after it creates the VNet. If the apply or
  `deploy.sh` still reports no watcher, run it again.
- Contributor on the Network Watcher's resource group is enough to create the resources. Network
  Contributor is not, because a flow log needs the storage account's key actions. The subscription
  also needs the `Microsoft.Insights` resource provider registered:
  `az provider register --namespace Microsoft.Insights`.

**What it costs.** In most regions, $0.50 per GB of flow logs collected after 5 GB free each month
per subscription, plus the blob storage the records take.

**Turning them off again** works differently on the two paths. On the Terraform path,
`create_flow_logs = false` deletes the flow log and the storage account, with every record in it.
`deploy.sh` does not delete them: a later run with `CREATE_FLOW_LOGS=false` leaves both in place, and
you delete them yourself if you want them gone.

### Reading the records

Nothing outside Azure can read a record until you say where it reads from, because the firewall
that keeps everyone else out keeps you out too. List the address:

```hcl
flow_log_reader_ip_rules = ["203.0.113.4"]
```

On the ARM path that is `FLOW_LOG_READER_IPS`, comma-separated. Each entry is one public IPv4
address or a CIDR range. Azure refuses a private range (anything under RFC 1918, so addresses
starting 10, 172.16 to 172.31, and 192.168), and refuses a `/31` or `/32` prefix, for which you
write the single address instead.

Three things about that list are worth knowing before you rely on it:

- **It cannot admit a reader inside the storage account's own region.** Azure's IP rules have no
  effect on requests originating in that region, because those arrive on private Azure addresses
  that a public-address rule cannot match, so listing the address does nothing and the reader is
  still denied. Admitting one takes a virtual network rule, which this onboarding does not manage.
  This list is for a machine outside the region.
- **It governs the data, not the resource.** Listing containers in the portal keeps working, unless
  something else blocks it, because a firewall rule applies to reading blobs and not to the
  management API. Reading a record is what it stops.
- **Add the address here, not on the storage account.** A rule you add by hand is removed the next
  time you apply, because this onboarding declares the account's network rules and an apply
  restores what it declares.

Leave the list empty until you need to read a record. Flow logs are written either way: Azure
Network Watcher reaches the account through the trusted-services exception, which is what this
onboarding turns on. You may start seeing 403s from Network Watcher in the account's activity log
once the firewall is on, which Azure documents as its normal behavior: it tries a key first, and
falls back to a token when that is refused.

### Reading them from inside the region

The list above cannot help a reader in the storage account's own region, and a private endpoint
is how you admit one. It gives the account an address inside this landing pad's VNet, so a
collector or a virtual machine there reaches the records over Azure's backbone and never over the
public endpoint the firewall guards:

```hcl
create_flow_log_private_endpoint = true
```

On the ARM path that is `CREATE_FLOW_LOG_PRIVATE_ENDPOINT=true`. It is off by default because a
private endpoint bills hourly plus per GB, where everything else in this section is free.

With it on you get the endpoint, the private DNS zone `privatelink.blob.core.windows.net` linked
to this VNet, and the zone group that keeps the account's blob name resolving to the endpoint's
address. All three go in the Network Watcher's resource group, beside the storage account.

**The zone is shared, and that is deliberate.** Every landing pad in that resource group uses the
one `privatelink.blob.core.windows.net`, because Azure resolves that name from a single zone and a
second one would be ignored. Each pad adds its own link to it, named for the VNet and a hash of
the VNet's id so two pads whose VNets share a name do not collide. If you already have that zone,
this adopts it and changes none of its records. Setting `CREATE_FLOW_LOGS=false` on the ARM route
later deletes nothing, this zone included. Terraform is different: turning `create_flow_logs` off
destroys the deployment and the resources it created, and the zone is one of them. It is shared,
so see [Serving a second organization](#serving-a-second-organization) before you turn it off in a
resource group that is not the only one using it.

The subnet they need is separate, and it is carved as soon as you turn flow logs on, whether or
not you ask for an endpoint. It takes the `/24` above the gateway range, it is empty until an
endpoint lands in it, and Azure bills nothing for an empty subnet. The endpoint gets a subnet of
its own rather than sharing the workstations' one, because everything in a subnet can reach a
private endpoint in it at the network layer, and these records are the audit trail of what those
workstations did.

Turn it on if a compliance scan asks for private endpoints on storage accounts by name, which
several do.

**Turning it off again does not remove the endpoint.** The endpoint is deployed by an ARM
template, and ARM's incremental mode never deletes a resource it stops declaring, so setting
`create_flow_log_private_endpoint = false` leaves the endpoint, the zone and the link in place and
still billing. Delete them yourself, and delete the zone only once nothing else resolves through
it. Setting `create_flow_logs = false` is the clean path: that removes the whole deployment, the
endpoint with it, and then the storage account and every record in it.

**Two landing pads cannot deploy their endpoints at the same time.** Azure serializes writes to
that one zone. When two pads deploy against it at once, one of them fails with a `Conflict` inside
a `DeploymentFailed`:

```
"code": "Conflict",
"message": "Another operation is pending for requested object. Operation group
  '...|privateDnsZones|privatelink.blob.core.windows.net' already has 1 operations like
  '/operations/type/UpsertPrivateDnsZone/...' queued."
```

The operation type names whichever object lost: the zone, this VNet's link to it, or the record
that points the account's blob name at the endpoint. Whichever it was, the deployment stopped
before it finished. Records keep arriving throughout, because Network Watcher writes them through
the trusted-services exception. What breaks is reading them from inside the VNet, because the blob
name resolves to the account's public address and the firewall refuses it.

Run the deployment again once the other pad has finished, which restores whichever part is missing.
On the ARM route that is `deploy.sh` with the same variables as the run that failed. Without
`CREATE_FLOW_LOGS=true` it deploys no flow logs at all, and without
`CREATE_FLOW_LOG_PRIVATE_ENDPOINT=true` it deploys them but declares no endpoint, zone or link. On the
Terraform route a plain `terraform apply` can report no changes while the pad is still incomplete,
so make the template run again:

1. Set `create_flow_log_private_endpoint` to `false` and apply.
2. Set it back to `true` and apply again.

Nothing is deleted on the way, because ARM's incremental mode leaves a resource it stops declaring
in place. The zone should then hold a link for this VNet, and a record for this pad's storage
account, which is the `flowlogs` name derived from the VNet's id above. If the zone itself lost the
race, both commands say so rather than returning an empty table:

```bash
az network private-dns link vnet list -o table \
  -g NetworkWatcherRG -z privatelink.blob.core.windows.net
az network private-dns record-set a list -o table \
  -g NetworkWatcherRG -z privatelink.blob.core.windows.net
```

Pass your own group to `-g` if you moved the Network Watcher
(`network_watcher_resource_group_name`, `NETWORK_WATCHER_RG`).

## A second region: name it, do not renumber it

An Azure VNet is regional. A second region means a second VNet joined by **global VNet
peering**, which is non-transitive and cannot join overlapping address spaces. Two regions on
one range can never be peered, and the fix at that point is to renumber and re-onboard — so
the allocation has to be right from the **first** apply, not fixed when you need it.

The Terraform module therefore derives the ranges rather than asking you to plan them. Name
your locations in `region_indexes`, and use the **same map in every region**:

```hcl
region_indexes = {
  "eastus"     = 0
  "westeurope" = 1
}
```

The module looks up `var.location`, so those two applies take `10.70.0.0/16` and
`10.71.0.0/16` whichever order you run them in and whichever `tfvars` file you reach for.

**Naming them is required**, from one region onwards, whenever the module creates the landing
pad. There is no signal in a fresh Terraform state that says "this is the second region", so a
module that accepted silence would hand your second apply the first one's range without a word
— the declaration is the signal, and it costs one line:

```hcl
region_indexes = { "eastus" = 0 }   # index 0 is the range you already have
```

Three mistakes are then refused at plan time rather than discovered at the peering: a location
the map does not name, two locations sharing an index, and an index outside `0`–`9`. What no
module can catch is an operator who *replaces* an entry instead of adding one — Terraform
cannot read the other region's state. Keep one map, shared.

Every subnet is carved out of whichever `/16` the VNet took, so there is nothing else to keep
in step:

| index | region | `vnet_address_space` | `subnet_prefix` | `governed_subnet_prefix` | `gateway_subnet_prefix` | `flow_log_private_endpoint_subnet_prefix` |
|---|---|---|---|---|---|---|
| `0` | first | `10.70.0.0/16` | `10.70.1.0/24` | `10.70.224.0/20` | `10.70.240.0/24` | `10.70.241.0/24` |
| `1` | second | `10.71.0.0/16` | `10.71.1.0/24` | `10.71.224.0/20` | `10.71.240.0/24` | `10.71.241.0/24` |
| `2` | third | `10.72.0.0/16` | `10.72.1.0/24` | `10.72.224.0/20` | `10.72.240.0/24` | `10.72.241.0/24` |

The last column is carved whenever `create_flow_logs` is set, and stays empty until you ask for a
private endpoint. The range is reserved either way, so turning that switch on later renumbers
nothing.

Index `0` is what this module has always created, so an existing single-region landing pad keeps
every range it has once you name its location at `0`, and the one-line addition is the whole
migration. Indexes run `0`–`9`
(`10.70.0.0/16`–`10.79.0.0/16`). Each cloud has a block of its own — AWS `10.60`–`10.69`, Azure
`10.70`–`10.79`, GCP `10.80`–`10.89` — so onboarding all three does not overlap them either.

**Bringing your own IPAM?** Set `vnet_address_space` and the subnets follow it;
`region_indexes` is then ignored and keeping the regions distinct is yours to do. Overriding an
individual subnet still works too.

**The ARM template enforces the same allocation**, through a `regionIndex` parameter that has
no default: the deployment is refused with `Missing input parameters: regionIndex` until you
say which region this is, and the five CIDR parameters become overrides that derive from it
when unset. The two paths produce byte-identical ranges for the same index, so the table above
is the authority for both. An existing deployment keeps every range it has by passing
`regionIndex=0`.

### …and reuse the identity, do not mint a second one

The ranges are only half of a second region. The other half is the **identity**, and the default
is wrong for every region after the first.

An Entra **app registration is tenant-wide** — it has no region and no resource group — while the
custom role this module deploys is scoped to **one** resource group. So a second apply left on the
defaults gives you a second app registration, with its own client id and therefore a second
identity to hand Ringleader, and *neither* of them can act in the other's resource group. Ringleader
uses one credential per namespace for its gateways, so the second one has nowhere to go.

Set `create_identity = false` in every region after the first and pass the first one's two ids:

```hcl
create_identity              = false
existing_client_id           = "…"   # first region: terraform output target_app_client_id
existing_principal_object_id = "…"   # first region: terraform output service_principal_object_id
role_name                    = "Ringleader Workstation Operator westeurope"
```

`role_name` has to differ because a custom role's display name is unique across the whole Entra
directory. With the first region's name, Azure refuses the second apply with
`RoleDefinitionWithSameNameExists`. On the ARM path, set a new `ROLE_NAME` in each region and keep
`APP_NAME` the same, so that `deploy.sh` reuses the identity.

That apply creates no app, no service principal and no federated credential. It deploys the custom
role into **its own** resource group and assigns it to the identity you already have, plus that
region's landing pad. `terraform destroy` in that region then removes that region's grant and
leaves the identity, because another region is still using it.

**Applying twice into one resource group is not a way around this.** It would mint the second app
anyway: nothing about an app registration is scoped by group or by location, so the identity
problem is untouched by where you point the apply. The second apply also has to rename the role,
the deployment records and the landing pad's resources, through `role_name`, `deployment_name` and
`name_prefix`. See [Serving a second organization](#serving-a-second-organization).

**Already applied twice and have two identities?** Nothing needs rebuilding. Grant the first
region's principal the second region's role, and hand Ringleader back only the first client id:

```bash
# ids from the FIRST region's outputs, and the role/RG from the SECOND
az role assignment create \
  --assignee-object-id "$(terraform output -raw service_principal_object_id)" \
  --assignee-principal-type ServicePrincipal \
  --role "<the second region's role_name>" \
  --scope "/subscriptions/<subscription-id>/resourceGroups/<second-region-rg>"
```

Then set `create_identity = false` in that region's tfvars before the next apply, so Terraform
stops managing the app it created and does not delete the assignment you just made. The second app
registration is then unused and can be deleted once nothing references it.

Ringleader's proxy VMs are regional, so each region runs its own; nothing here requires the
regions to be joined at all until you want one proxy to serve several. Global VNet peering
also charges for cross-region transfer, which is a second reason to keep a proxy local.

### Checking the allocation without an Azure subscription

The module ships its allocation rules as tests, so a change to them cannot quietly renumber a
landing pad. They mock both providers and only ever `plan`, so they need no credentials:

```console
$ cd azure/terraform && terraform init && terraform test
```

## Serving a second organization

One Azure subscription can hold the workstations of several Ringleader organizations. Nothing about
the trust is shared: each organization gets its own issuer and subject, and the federated credential
pins both.

> **Sharing a resource group is not a boundary between the two, and nothing below makes it one.**
> The custom role is assigned at the resource group, and inside it the role can write and delete
> virtual machines and disks. So one organization's Ringleader can delete the other's workstations,
> or detach a data disk of theirs and attach it to a machine of its own and read what is on it.
> With egress control on, which is the default, it can also rewrite the network security rules the
> other organization's policies compile into.
>
> What the table below gives you is a second apply that works: names that do not collide. It does
> not give you isolation. **A resource group per organization is the answer, and it is this
> module's recommended shape anyway** -- the role is scoped to one group precisely so that the
> group is the blast radius.

**What the second apply needs depends on whether it gets its own resource group.** Almost
everything this module creates is scoped to the resource group, so the answer is short in the case
the module recommends anyway.

**A second organization in its own resource group needs two things renamed: `role_name`, and
`app_display_name` on the ARM route.** Both are tenant-wide, so a resource group of its own
protects neither. A custom role's *display* name has to be unique across the whole Entra directory,
however narrow the scope it is assignable at, so the second apply is refused with
`RoleDefinitionWithSameNameExists` even though the two roles would be distinct objects. And an app
registration belongs to the tenant as well, which is what makes the ARM route's reuse of it
dangerous rather than untidy: see *the app registration is where the two routes differ* below.

Everything else is group-scoped: the VNet, its subnets, the NSGs and the deployment records in this
group collide with nothing outside it. The ARM route makes two of those records and Terraform one.
The flow-log record is created in the Network Watcher's resource group instead, and its name already
includes this group's name.

The role refusal lands after the app registration and, on the ARM route, the federated credential
already exist, so set both names before the second organization's first apply rather than after it
fails.

**Two organizations sharing one resource group need their own names for everything.** Set all of
these:

| What | Terraform | ARM (`deploy.sh`) | Why |
|---|---|---|---|
| The app registration | `app_display_name` | `APP_NAME` | see below: on the ARM route the name is what the script matches on |
| The custom role | `role_name` | `ROLE_NAME` | a custom role's display name is unique per Entra directory, as above |
| The role deployment record | `deployment_name` | `ROLE_DEPLOYMENT_NAME` | an ARM deployment is a named object in the group |
| The network deployment record | n/a | `NETWORK_DEPLOYMENT_NAME` | as above. Terraform deploys the network itself and needs none |
| The landing pad's resources | `name_prefix` | `NAME_PREFIX` | the VNet, its subnets and the NSGs are named per group |
| The address range | `region_indexes`, or `vnet_address_space` | `REGION_INDEX`, or `VNET_CIDR` | two VNets on one range can never be peered |

Two more things are worth knowing rather than setting.

**The app registration is where the two routes differ, and the ARM route is the dangerous one.**
An app registration belongs to the tenant, not to a resource group or a subscription, so neither
route is protected by giving the second organization its own group. Terraform creates a second
registration: Entra does not make display names unique, so you end up with two called
`ringleader-workstations` and telling them apart means reading their client ids. `deploy.sh` does
something worse. It looks the app up **by display name**, reuses the one it finds, and then deletes
and recreates the federated credential `ringleader-oidc` with the second organization's issuer and
subject. That destroys the first organization's trust, before the run reaches anything that could
fail. Set `app_display_name` (`APP_NAME`) on the second organization's first command.

**Artifact storage is the one grant a shared resource group really does share, and naming an
account does not narrow it.** `enable_artifact_storage` is on by default, and the custom role is
assigned at the resource group, so with it on the role is permitted to read, write and delete every
blob in that group. Two organizations in one group are therefore each permitted the other's sealed
agent-session transcripts and workflow file outputs. Setting `artifact_storage_account_name`
(`ARTIFACT_STORAGE_ACCOUNT`) does not fix it: the account name narrows what Ringleader may DO, by
dropping the account and container management actions, and not which account it may reach, because
the blob data actions are granted at the group. One remedy separates two organizations, and it is the one
this module is built around: give each its own resource group. Setting `enable_artifact_storage`
to false (`ARTIFACT_STORAGE=0`) keeps payload blobs out of a shared group and nothing else -- the
role's compute and disk actions are group-scoped either way, so it does not make two organizations
unable to reach each other.

Azure has no equivalent of the other clouds' `artifact_storage_bucket_prefix`, and deliberately
declares none: its bound is the resource group, and Azure offers no name-prefix condition on these
control-plane actions.

**Flow logs with a private endpoint share one DNS zone.** The storage account, the flow log and the
VNet link are all derived from the VNet's id, so they never collide. The private DNS zone is
different: `privatelink.blob.core.windows.net` is the name Azure requires for blob private
endpoints, so it cannot be renamed, and both organizations' deployments declare that one zone in
the Network Watcher's resource group. That is shared state rather than a collision, and it has two
consequences. Two organizations that both set `create_flow_log_private_endpoint`
(`CREATE_FLOW_LOG_PRIVATE_ENDPOINT`) cannot deploy at the same time, which
*[Reading them from inside the region](#reading-them-from-inside-the-region)* covers. And on the
Terraform route, the first organization turning `create_flow_logs` off destroys its deployment,
which tries to take the shared zone with it while the second organization is still resolving
through it. Point one of them at a Network Watcher resource group of its own
(`network_watcher_resource_group_name`, `NETWORK_WATCHER_RG`) if you want them independent, and
turn flow logs off in a shared group only when nothing else is using the zone.

## What you return to Ringleader

| Value | How to get it |
|---|---|
| **app client id** | printed by `deploy.sh` / `terraform output` |
| **tenant id** | printed by `deploy.sh` / `terraform output handoff` |
| **subscription id** | `az account show --query id -o tsv` |
| **resource group** | the one you scoped |
| **subnet id** (only if you created a network) | `terraform output handoff` |
| **governed subnet id** (only if you turned it on) | `terraform output handoff`. It is the `spec.subnet` of the CloudIdentity for the workstations that carry an egress policy, where the namespace runs a proxy. See [Setting these values on a CloudIdentity](#setting-these-values-on-a-cloudidentity) |
| **additional governed subnet ids** (three on the defaults) | `terraform output handoff`, or printed by `deploy.sh`. One for each further namespace that runs a proxy, used on that namespace's workstations only. See [One governed subnet per namespace that runs a proxy](#one-governed-subnet-per-namespace-that-runs-a-proxy) |
| **gateway subnet id** (only if you reserved one) | `terraform output handoff`, or printed by `deploy.sh`. It goes on the CloudIdentity in `spec.edgeSubnets`, beside the governed subnet id, or on an `Edge` you declare yourself as `spec.subnet`. It never goes on a workstation. No gateway VM is built until an `Edge` has it. See [Naming the Edge's subnets on a CloudIdentity](#naming-the-edges-subnets-on-a-cloudidentity) |
| **`artifact_storage_grant`** (`managed` or `named`) | `terraform output handoff` — the `Storage` object's `spec.grant`, if you want payloads in a storage account of yours |
| **`artifact_storage_account_name`** (named width only) | `terraform output handoff`, with the container Ringleader should write to. On the managed width Ringleader creates both itself |

### Setting these values on a CloudIdentity

A CloudIdentity is the Ringleader object a namespace admin writes to say how that namespace's
workstations run in your subscription. Its `spec.defaultProviderConfig` fills in a value a
workstation leaves out, and its `spec.overrideProviderConfig` sets a value that wins over the
workstation's own. By default a namespace member cannot set the subnet on a workstation, so it goes
here. With no `selector`, a CloudIdentity applies to every Azure workstation in its namespace:

```yaml
apiVersion: core.ringleader.dev/v1
kind: CloudIdentity
metadata:
  name: azure
  namespace: team-a
spec:
  provider: azure
  cloudAccountRef: <your CloudAccount's name>
  defaultProviderConfig:
    azure:
      subnetId: <subnet id>
```

`cloudAccountRef` names the CloudAccount, the Ringleader object that holds the app client id and the
tenant id from the table above.

Each workstation takes its settings from one CloudIdentity: the one with the highest `priority`
among those that select it. Where a namespace runs a proxy, its workstations that carry an egress
policy go in the governed subnet. For those workstations, write a second CloudIdentity with a higher
`priority` that selects them by a label you choose. Repeat in it every value the first one sets
apart from the subnet, because only one CloudIdentity applies:

```yaml
apiVersion: core.ringleader.dev/v1
kind: CloudIdentity
metadata:
  name: azure-governed
  namespace: team-a
spec:
  provider: azure
  cloudAccountRef: <your CloudAccount's name>
  priority: 10
  selector:
    matchLabels:
      egress: governed
  subnet: <governed subnet id>
```

`spec.subnet` puts every workstation this CloudIdentity selects in that subnet. It also claims the
subnet for the namespace, so Ringleader refuses another namespace's workstation there. Name the
subnet in `spec.subnet` only, because Ringleader refuses a CloudIdentity that also names one in
`defaultProviderConfig` or `overrideProviderConfig`. Never name the shared workstations subnet
in `spec.subnet`, since the claim would refuse any workstation another namespace places in it.

A workstation labeled `egress: governed` then goes in the governed subnet, and one without the label
takes the first CloudIdentity's subnet.

### Naming the Edge's subnets on a CloudIdentity

An `Edge` is the Ringleader object that declares the egress gateway VM. Ringleader can create one
when a workstation first needs it, but only once Ringleader turns that on for your organization. It
then reads the two subnets from `spec.edgeSubnets` on the CloudIdentity. Add this block under `spec`
of the first CloudIdentity above, the one named `azure` with no `selector`:

```yaml
  edgeSubnets:
    eastus:
      edge: <gateway subnet id>
      workstations: <governed subnet id>
```

- The key is the region your workstations run in, for example `eastus`. Add one entry per region.
- `edge` is the subnet the gateway VM runs in. Paste both ids whole, from `/subscriptions/` to the
  subnet's name.
- `workstations` is the subnet the gateway steers. It is optional: leave the line out if you have no
  governed subnet. In a further namespace that runs a proxy, use that namespace's own
  additional governed subnet id instead.

Do not put the block on `azure-governed` only. Ringleader reads it from the CloudIdentity with no
`selector` when there is one, whatever the `priority` of the others. Keep `azure-governed` as it is:
its `spec.subnet` is what places a workstation in the governed subnet.

You can also declare the `Edge` yourself, and until creation on demand is turned on you must. Put the
gateway subnet id on it as `spec.subnet`.

## Revoking

- **Terraform:** `terraform destroy`.
- **ARM / az:** delete the federated credential (cuts federation, keeps the app):
  `az ad app federated-credential delete --id <appId> --federated-credential-id ringleader-oidc`.
  Or delete the app entirely: `az ad app delete --id <appId>`. After either one, Ringleader can get no
  new Azure token. One it already holds can work until it expires, usually within 90 minutes.

  The custom role and its assignment stay behind. Delete them too, with your `ROLE_NAME` in place of
  the default if you set one. If you onboarded several regions, repeat this with each region's role
  name and resource group:

  ```bash
  GROUP="/subscriptions/<subscription-id>/resourceGroups/<resource-group>"
  ROLE="Ringleader Workstation Operator"
  az role assignment delete --role "$ROLE" --scope "$GROUP"
  az role definition delete --name "$ROLE" --scope "$GROUP"
  ```

  If an earlier version of `deploy.sh` also created a role on the subscription,
  [delete that one too](../README.md#a-role-on-the-azure-subscription).

More detail: <https://docs.ringleader.dev/guides/onboard-azure/>.
