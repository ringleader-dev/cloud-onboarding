# Onboarding Google Cloud

Let a Ringleader control plane run **workstation VMs** in **one of your GCP projects**
with minimum permissions and **no static keys** — by trusting Ringleader's OIDC issuer
through **Workload Identity Federation**.

## The model

```
Ringleader control plane
  |  signs a short-lived OIDC token:  iss = <issuer>/org/<org-id>,  sub = org:<org-id>
  v
Workload Identity Pool + OIDC provider in YOUR project
  |  admits ONLY sub = org:<org-id>  +  the per-org audience
  v
ringleader-workstations@<your-project>   (the service account you create)
  |  roles/compute.instanceAdmin.v1  +  roles/compute.networkUser
  |  +  roles/iam.serviceAccountUser  +  a small custom role       (project-scoped)
  v
creates / manages / deletes workstation VMs in YOUR project
```

- **Keyless.** No service-account key is created. Ringleader exchanges its signed token
  for a short-lived federated token and impersonates your service account, bounded by
  the IAM grants below. Delete the pool and access stops.
- **Pinned to your org.** The provider trusts Ringleader's issuer **and** requires the
  token's subject to be exactly `org:<org-id>` — never a pool-wide wildcard. A
  token minted for any other customer is refused at the token exchange.
- **Least privilege.** The base grant is three predefined roles and one small custom role, with no
  `owner`, `editor` or billing role:
  - `roles/compute.instanceAdmin.v1` manages instances and disks. It also lists the machine types
    your region offers, so that a person creating a workstation picks from those.
  - `roles/compute.networkUser` attaches a NIC to your subnets.
  - `roles/iam.serviceAccountUser` attaches a service account to a VM Ringleader creates.
  - The custom role `ringleaderManagedIdentities` creates, updates and deletes service accounts in
    this project, and cannot grant one a role. The next section says what Ringleader creates them
    for.

  The features that are on by default add more, including project IAM administration. Each has its
  own section below, with the switch that turns it off.

## Which service account each VM runs as

A GCE VM proves who it is to Ringleader with a **Google-signed instance identity
assertion**, and the metadata server issues one only for a VM that **has an attached
service account**. So Ringleader attaches one to every VM here that proves its identity
this way:

- **A workstation whose CloudIdentity names a service account** runs as that account. The
  name goes in the CloudIdentity's `spec.serviceAccount.accountId`. Ringleader refuses a workstation
  that sets a service account in its own `providerConfig`.
- **A workstation whose CloudIdentity names none** runs as `rl-box-noroles`, one service
  account in this project with **no roles at all**. Ringleader creates it the first time a
  workstation needs it, every such workstation shares it, and Ringleader never deletes it.
- **The egress gateway** runs as a service account of its own, also with no roles, which
  Ringleader creates with the gateway VM and deletes with it.

A workstation whose configuration Ringleader pushes over SSH (`configDelivery: push`, which a
Ringleader deployment has to allow) does not need one, and runs as no service account unless
its CloudIdentity names one.

Attaching any of these requires `iam.serviceAccounts.actAs` on it, which is why
`roles/iam.serviceAccountUser` is in the base grant above and not optional. Without it, the
first create of a VM that needs an account fails with a `403`. Ringleader creates the
role-less accounts with a custom role this onboarding always grants
(`ringleaderManagedIdentities` by default).

**The default compute service account is the fallback.** This project can refuse to create a
service account: an organization policy enforces `iam.disableServiceAccountCreation`, or that
custom role is missing. Then the egress gateway and every workstation whose CloudIdentity names
none run as the project's **default compute service account** instead. Their status says so.

Two consequences worth acting on, both reasons to give Ringleader a **project of its own**:

- **`roles/iam.serviceAccountUser` is project-scoped**, so it permits acting as any
  service account in this project. In a project that also holds a powerful service
  account, this reaches it.
- **Check what your default compute service account holds.** Unless your organization enforces the policy
  `iam.automaticIamGrantsForDefaultServiceAccounts` (on by default for organizations created
  on or after May 3, 2024), Google grants that account `roles/editor` on the project, so a VM
  that falls back to it runs with project editor.
  Remove that binding if you do not want it. To choose the account yourself, create one and
  name it in the CloudIdentity's `spec.serviceAccount`, with `autoCreate: false` and
  `autoDelete: false` so Ringleader attaches it without creating or deleting it. Attaching
  it needs nothing beyond the `actAs` Ringleader already has.

## Before you start

Ringleader gives you two values:

- **`ISSUER_URL`** — e.g. `https://oidc-app.ringleader.dev` (no trailing slash).
- **`ORG_UID`** — your Ringleader organization id, a UUID like
  `0192f5bf-af83-7178-8d0a-f1c7aea06bde`.

## Two ways to apply

| Path | Use when |
|---|---|
| **[Terraform](terraform/)** | you manage infra as code |
| **[gcloud](gcloud/)** | you prefer the CLI (idempotent scripts) |

### gcloud quick start

```bash
export PROJECT=my-company-dev-workstations
export ISSUER_URL='https://oidc-app.ringleader.dev'
export ORG_UID='0192f5bf-af83-7178-8d0a-f1c7aea06bde'

cd gcloud
./onboard.sh          # prints the three values to hand back to Ringleader
./verify.sh
# optional, if you don't already have a subnet:
REGION=us-central1 ./network-landing-pad.sh
```

### Terraform quick start

```bash
cd terraform/examples/standalone
cp terraform.tfvars.example terraform.tfvars   # then edit
terraform init && terraform apply
terraform output handoff
```

## Reaching your workstations

Ringleader has **no bastion and no SSH tunnel**: `rl shell`, `rl tmux`, port-forwards,
and VS Code Web all dial the workstation on **TCP 22**. Bringing a workstation up needs
only *egress*, so one can finish setting up, report `Ready`, and still be unreachable.

On GCP a workstation gets an **external IP by default** (opt out per workstation with
`providerConfig.gcp.assignPublicIp: false`). A custom VPC has **no firewall rules** and GCP
denies ingress by default, so a workstation is reachable only where a firewall rule allows it.

**Ringleader admits SSH to its own workstations.** It adds a network tag of its own to every
workstation it creates. It then writes one VPC firewall rule in the workstation's network, admitting
TCP 22 and 2222 from any address to VMs carrying that tag. A workstation with an external IP is
reachable on those ports from the internet. One without is reachable from anywhere that can route to
the VPC. A VM Ringleader did not create does not carry the tag unless
you add it, so the rule does not reach it. The `enable_egress_control` grant is what lets
Ringleader write the rule. An ingress deny rule of your own with a priority number of `900` or
lower takes precedence over it, and so does a deny in a hierarchical firewall policy.

`ssh_source_ranges` adds a rule of your own on TCP 22, for the CIDRs your engineers connect from:

```hcl
create_network    = true
ssh_source_ranges = ["203.0.113.0/24"]   # the CIDRs your engineers connect from
```

That creates one rule (`ringleader-allow-ssh`) targeting the `ringleader-workstation`
network tag, so it applies to the VMs carrying that tag and nothing else. Ringleader puts the tag
on a workstation when neither the workstation nor its CloudIdentity sets `networkTags`. A list,
normally set on the CloudIdentity as
[Setting these values on a CloudIdentity](#setting-these-values-on-a-cloudidentity) shows, must
include the tag: `networkTags: [ringleader-workstation]`.

Your rule keeps a workstation reachable from those CIDRs when Ringleader cannot write its own
rule, in which case the workstation reports `SSHAdmissionMissing`. That happens, for example, when
egress control is off. Leave `ssh_source_ranges` empty and Ringleader's rule is the only one
admitting SSH from outside the workstation subnets, unless a firewall rule of your own does.

### A second SSH port — opened to the same people as 22

Some Ringleader workstation types run their **own SSH daemon on a secondary port** inside the VM,
while the VM's own sshd keeps 22, and `rl shell` dials that port for such a workstation. To open
it:

```hcl
create_network              = true
secondary_ssh_source_ranges = ["203.0.113.0/24"]
```

(or `SECONDARY_SSH_RANGES=203.0.113.0/24` for `network-landing-pad.sh`). That adds one rule,
`ringleader-allow-secondary-ssh`, targeting the **`ringleader-secondary-ssh`** network tag, so it
reaches only the workstations you tag with it. A namespace admin puts that tag **alongside** the
first one, in the CloudIdentity that selects those workstations:

```yaml
spec:
  defaultProviderConfig:
    gcp:
      networkTags: [ringleader-workstation, ringleader-secondary-ssh]
```

A list without `ringleader-workstation` takes the workstations out of `ringleader-allow-ssh` and
`ringleader-allow-internal`, the two rules that target that tag. When only some of a namespace's
workstations need the port, give them a CloudIdentity of their own, as
[Setting these values on a CloudIdentity](#setting-these-values-on-a-cloudidentity) shows.

Leave `secondary_ssh_source_ranges` unset and it follows `ssh_source_ranges`, which is empty by
default, so **no rule of your own is created**. Ringleader's own rule admits 2222 to its workstations
either way. Ringleader tells you whether the workstations you plan to run need this port. You never
supply the port number: the module carries it, so it cannot drift from the port Ringleader dials.

## Optional: let Ringleader create the per-user identities

Ringleader can **provision** a dedicated service account per workstation user and **bind
roles** to it, so one workstation can (say) read one bucket. A workstation runs as a service
account without this (above). What this adds is Ringleader creating an account per user and
granting it roles for you. It is **on by default**, and it is the one
default here most worth a deliberate decision, because it is not free:

| capability | role it needs |
|---|---|
| create/delete the per-user SA | `roles/iam.serviceAccountAdmin` |
| bind roles to it on the project | `roles/resourcemanager.projectIamAdmin` |

`roles/resourcemanager.projectIamAdmin` can grant any role in the project to any principal,
including `roles/owner` to itself. An IAM condition on `iam.googleapis.com/modifiedGrantsByRole`
could cap which roles it grants, but the cap would also limit what a workstation may be given.
That is why this onboarding asks for a **project dedicated to Ringleader workstations** instead.
In a project that holds anything else, set `enable_workstation_identities = false` (or
`WORKSTATION_IDENTITIES=0`). The feature then fails closed with a `403` and nothing else changes.

You can get the same end result without granting either: create the service accounts and
their role bindings yourself, and name one in the CloudIdentity's `spec.serviceAccount`,
with `autoCreate: false` and `autoDelete: false`. Ringleader attaches an account it did not
create using the `actAs` it already holds.

## Optional: egress control

By default a workstation can reach anything your network routes. Ringleader can narrow that
to an allowlist you declare in the workstation manifest — a set of IP ranges and hostnames —
enforced by VPC firewall rules that Ringleader creates and keeps in step with the manifest.

It is **on by default**, and granting it restricts nothing on its own: until you declare an
egress policy on a workstation, the places it can connect to do not change. The same grant
lets Ringleader write the firewall rule that admits SSH to its workstations, described in
[Reaching your workstations](#reaching-your-workstations). To opt out:

```hcl
enable_egress_control = false
```
```bash
EGRESS_CONTROL=0 ./onboard.sh    # the gcloud path
```

What that grants is a **custom project role** with fourteen permissions and nothing else:

| | |
|---|---|
| `compute.firewalls.create` / `delete` / `get` / `list` / `update` | create and maintain the firewall rules that carry each policy, and the rule that admits SSH to Ringleader's workstations |
| `compute.routes.create` / `delete` / `get` / `list` | the static route that steers a workstation's traffic at the egress gateway, when a policy names hostnames rather than address ranges |
| `compute.networks.updatePolicy` | creating that route additionally requires it — the one that is easy to leave out and hard to diagnose |
| `compute.addresses.create` / `delete` / `get` / `list` | for reserving one fixed public address for the egress gateway. Ringleader does not use these yet, so the gateway's public address changes when Ringleader replaces that machine |

Deliberately **not** `roles/compute.securityAdmin`, which is the usual answer and reaches
further than this needs — it also carries Cloud Armor security policies, SSL policies and
certificates. Changing which policy a workstation is on is a network-tag change, which
`roles/compute.instanceAdmin.v1` already permits, so no extra grant is needed for that.

Ringleader compiles each distinct policy into **one set of firewall rules** targeted by network
tag, so a fleet of a hundred workstations sharing a policy costs one set rather than a hundred.
The rules are **static** — written when a policy changes, never per connection and never per
DNS answer.

**A set is three rules or so, not one**, and that is GCE rather than a choice: a rule is
`allowed` **or** `denied` and never both, so a default-deny policy needs at least one of each —
one allow rule per group of destinations sharing a port set, plus an IPv4 deny and an IPv6 deny.
An AWS security group carries no deny at all and an Azure NSG carries both in one object, so the
same policy costs fewer objects there.

That is worth knowing because of the quota it lands in: GCP caps **firewall rules per network**
(500 by default, raisable) and **routes per project** (300 by default, raisable), and egress
control spends from both — the rules above, and one steering route per policy that names
hostnames. Neither is near for a handful of policies; both are worth a quota increase before a
fleet with dozens of distinct ones. `gcloud compute project-info describe` reports your limits
and current usage under `FIREWALLS` and `ROUTES`.

GCP is the easiest of the three clouds to steer, and worth knowing why: a custom static route
can be scoped by **network tag**, so per-policy steering needs no extra subnet. On AWS and
Azure a route table attaches to a *subnet*, so per-policy steering there needs a subnet per
policy.

### What can defeat a policy here, and the priority band that is yours

Nothing in this module changes when a workstation declares a policy, and there is no second
subnet, tag or id to hand back: a GCE firewall rule can carry an explicit `denied` clause, so the
rule set Ringleader compiles narrows the workstation on its own.

What *can* defeat a policy is an egress rule of your own, because GCE evaluates firewall rules by
priority and **the lowest number wins**:

| priority | rule |
|---|---|
| `0`–`899` | **yours** — deliberately left free, so you can always override Ringleader in your own VPC |
| `900` | the policy's allowances, written by Ringleader |
| `1000` | the policy's default-deny, written by Ringleader |
| `65535` | GCP's own implied allow-all egress, which the deny above exists to beat |

So an `EGRESS` / `allow` rule of yours below `900` wins over the deny, and a workstation carrying
the policy reaches whatever that rule permits — while Ringleader still reports the policy as
enforced, because it checks the objects it wrote and not yours. That is the intended escape hatch
rather than a defect, but it is worth knowing before the first policy, and it is the one thing on
this cloud that makes an enforced-looking workstation unenforced.

**This module creates no egress rule at all**, so a VPC it built is clear. In a VPC you already
had, check before you rely on a policy:

```bash
gcloud compute firewall-rules list --project "$PROJECT" --filter='direction=EGRESS' \
  --format='table(name, network.basename(), priority, disabled,
                  targetTags.list():label=TARGET_TAGS,
                  destinationRanges.list():label=DEST_RANGES,
                  allowed[].map().firewall_rule().list():label=ALLOW)'
```

Anything there with a priority under 900, an `ALLOW` clause and either no target tags or a tag
your workstations carry is wider than the policy you are about to declare.

### A policy also stops workstations reaching each other

`allow_internal_traffic` (on by default) creates an **ingress** rule, and until a workstation
declares a policy that is the whole story — GCP's implied egress rule is what lets the box open
the connection in the first place. Once it carries a policy, the default-deny applies to what the
box *initiates* too, so workstation-to-workstation traffic stops unless the policy names the
subnet range. If your workflows split work across boxes, list `subnet_cidr` (and any
`additional_regions` range) among that policy's allowed destinations.

## Room for the egress gateway

Restricting egress by **hostname** (rather than by IP range) needs the connection read by
something that can see the hostname on it, and no cloud offers that per workstation — so
Ringleader runs a small **egress gateway** VM in your project. It builds and maintains that VM
itself, once a workstation declares a policy naming hostnames, and it is a **billed** instance.

**On GCP that VM runs in the workstations' own subnet, not in a subnet of its own.** Steering here
is scoped by network tag and the proxy carries no such tag, so it sits beside the boxes without
steering itself. `Edge.spec.subnet` is **refused** on this provider, so there is no
gateway subnet id to hand back.

**One organization policy can stop it being created at all.**
`constraints/compute.vmCanIpForward` — the gateway VM **must** forward packets it is not the
destination of. That is what a next-hop route means, and GCE drops such packets silently without
it, so the VM is always created with `--can-ip-forward`. If that constraint is enforced on this
project, allow it an exception before you declare a policy that names hostnames; otherwise the
create fails and hostname-level egress control simply never starts.

**It needs no external address for its own traffic, and this landing pad is why that works.** The
Cloud NAT below is created with `ALL_SUBNETWORKS_ALL_IP_RANGES`, so it covers the workstations
subnet the gateway VM runs in and the VM reaches the internet without an address of its own. It
takes one when it first forwards a port to a steered workstation, as
[below](#reaching-a-workstation-the-gateway-steers) describes. A custom-mode VPC denies every
ingress it has no rule for, and the rules naming this VM are the ones this README lists.

**But NAT is metered, and for a busy gateway an address is cheaper.** Cloud NAT processes at
`$0.045/GiB`, while an external address costs about `$3.65/month` — so the address pays for
itself at roughly **80 GiB/month** through one gateway, and less once Cloud NAT's own per-VM
hourly charge is counted. Above that, set `spec.publicAddress: true` on the `Edge`, and
the gateway takes an address even when it forwards no ports. Where
`constraints/compute.vmExternalIpAccess` is enforced the address is **refused**. The gateway then
keeps serving its workstations through Cloud NAT, reports the refusal on the `Edge`, and
asks again later.

**The one firewall rule this needs is created for you.** The proxy VM carries the network tag
`ringleader-egress-gateway`, and `ringleader-allow-gateway` — created alongside
`ringleader-allow-internal`, over the same ranges and the same protocols — is what admits your
workstations to it.

It is a rule of its own rather than part of `ringleader-allow-internal`, which targets the
workstation tag the proxy does not carry. Without it a custom-mode VPC drops every forwarded
packet at the proxy's NIC and nothing behind the gateway reaches the internet.

`ringleader-allow-gateway` follows no switch of its own. `allow_internal_traffic = false` (or
`ALLOW_INTERNAL=0`) still turns off workstation-to-workstation traffic — a real posture choice — and
leaves this rule in place, because admitting your workstations to the machine that polices their
egress hardens nothing when removed and breaks egress control while leaving it looking enforced. If
you never use hostname-level egress control there is no proxy VM, nothing carries the tag, and the
rule admits nobody.

### Reaching a workstation the gateway steers

Once a policy naming hostnames steers a workstation, that box **stops answering on its own address
from outside this VPC**. `rl shell`, `rl code`, `rl file`, `rl logs`, `rl tmux` and
`rl troubleshoot`'s live probes all stop working. Its egress keeps working, through the gateway,
the whole time.

That is the steering route doing exactly what it is: a `0.0.0.0/0` static route is
destination-keyed and stateless, so it carries the **reply** to a connection the box never opened
as much as it carries traffic the box sends. An SSH segment arriving on the workstation's external
address is answered towards the gateway instead of back the way it came.

Nothing inside the box repairs it, and that is not an oversight — a guest routing table does not
participate in VPC routing, which is precisely the property that stops a governed box's own root
escaping the chokepoint. The gateway cannot forward the reply either: it is sourced from the box's
**internal** address, which neither the fabric nor your client would accept. So the management
connection has to **terminate at the gateway** and reach the box from inside the VPC.

**Ringleader arranges that.** By default the gateway VM forwards one port to each steered
workstation that has an external address of its own. It takes an external address itself the first
time it does. Ringleader admits those ports with a VPC ingress rule it writes in this project, from
any address, targeting a network tag that only its gateway VMs carry. The gateway keeps the
caller's source address when it forwards a connection, so the workstation's own SSH rule still
decides who may open it. The forward admits nobody the workstation would not have admitted at its
own address, and the workstation's SSH daemon still authenticates every session.

**To keep steered workstations off the internet, declare it on the gateway.** Set
`spec.inboundManagement: false` on the `Edge`. The gateway then forwards no ports, and a
steered workstation is reachable only from inside this VPC, over VPN, Interconnect or peering. It
**reports** that rather than looking healthy while nobody can open it: `EgressEnforced: True`,
reason `InboundUnreachable`. To keep the gateway VM from taking an external address for this at
all, declare it before the gateway first forwards a port. A gateway VM keeps an external address it
already holds until it is rebuilt.

**This landing pad adds a rule of its own, and it follows `ssh_source_ranges`.** It is
`ringleader-allow-gateway-management`, targeting the `ringleader-egress-gateway` tag, so it reaches
the appliance and nothing else in this VPC:

```hcl
create_network    = true
ssh_source_ranges = ["203.0.113.0/24"]   # the gateway admission follows this
```

It follows rather than asking again because it is not a second decision about who your engineers
are — it is the first one still being true after a policy steers one of their boxes.

**What it admits, exactly.** A GCE ingress rule matches by *source range* wherever the source sits,
so read it as "these CIDRs may reach the appliance" rather than "the internet may not":

- From **outside** this VPC it opens nothing while the gateway VM has no external address.
- From **inside** this VPC, from a network you have joined to it (VPN / Interconnect / peering), or
  from any range of yours that overlaps `network_cidr`, it takes effect the moment you apply — which
  is the case whenever your `ssh_source_ranges` are private ranges.

Behind it is the appliance's own sshd, which accepts only the keys Ringleader puts there, so the
rule follows the list you already chose for machines in this VPC and never widens past it. Where
Ringleader cannot write its own rule, this one also admits the forwarded ports.

**You never supply the ports.** The module and the script carry the set, so it cannot drift from
what Ringleader listens on — and the set is deliberately an *envelope* (TCP 22 plus a forwarded
range) rather than one port, because a landing pad is applied once and both ways of carrying a
session through an appliance have to fit inside what you already applied.

**To close it** — it does admit SSH to the appliance itself, so this is a posture you may prefer:

```hcl
gateway_management_source_ranges = []
```
```bash
GATEWAY_MANAGEMENT_RANGES=none ./network-landing-pad.sh
```

Ringleader's own rule stays, so a steered workstation is still reachable through the gateway. To
keep it off the internet, set `spec.inboundManagement: false` as described above.

### The reserved range

The module still reserves an empty range beside the workstations subnet, on by default, taking the
241st `/24` of `network_cidr` — `10.80.240.0/24` on a new landing pad. **Nothing is placed in it.**
It exists so the three clouds address alike and a later renumbering does not collide with a range
already spoken for. To skip it:

```hcl
create_gateway_subnet = false
```
```bash
GATEWAY_CIDR=none ./network-landing-pad.sh
```

Either way, GCP does not bill for a subnet, and Cloud NAT already covers every range in the region,
so the proxy has upstream egress with no further setup.

### GCP needs no subnet for the workstations that proxy governs

Here Ringleader governs a workstation by adding a **network tag** to it when it carries an egress
policy. An untagged workstation beside it is untouched. So the governed fleet needs no range of its
own, and no CloudIdentity of its own either. `create_governed_subnet` is **off by default**. It is
on by default on AWS and Azure, where the proxy steers a whole subnet instead:

```hcl
create_governed_subnet = true   # its range derives: the 15th /20 of network_cidr
```
```bash
GOVERNED_CIDR=10.80.224.0/20 ./network-landing-pad.sh
```

Turn it on if you want the governed fleet in a range of your own firewall rules can name, or
simply to keep one manifest shape across all three clouds. It buys no isolation the tag does not
already give you. When it is on, `allow_internal_traffic` covers its range too — a workstation
does not stop being a workstation because a proxy steers it.

## Optional: artifact storage in a bucket of yours

Ringleader holds **artifact payloads** — the sealed transcript of an agent session above all,
plus workflow file outputs and files a workstation publishes. By default those bytes go to a
bucket Ringleader owns. `enable_artifact_storage` (`ARTIFACT_STORAGE` on the script path), **on
by default**, lets them go to a bucket in this project instead.

Nothing is written here until a Ringleader namespace declares a `Storage` object naming a
bucket. Until then this is authority and nothing else, exactly like egress control.

### The two widths, and how you pick

**Managed** — leave `artifact_storage_bucket` unset. Ringleader creates and converges its own
buckets, so their names, layout and lifecycle rules can change without you re-applying anything.
The grant is a custom role bound with an **IAM condition**:

```
resource.name.startsWith("projects/_/buckets/ringleader-")
```

An object's resource name is `projects/_/buckets/<bucket>/objects/<object>`, so one prefix test
covers the bucket and everything in it, and a request against anything else — including a bucket
you already have — fails the test and is refused. A project boundary alone would not be enough
here: unlike compute, where the worst case is a machine we created, an unbounded storage grant
can **read** what is already in the project.

Bucket *creation* cannot carry that condition, because `storage.buckets.create` authorizes
against the **project** — the bucket does not exist yet. So it sits alone in a second role,
`ringleaderArtifactStorageProvision`, holding that one permission: it can create a bucket and can
do nothing to any bucket, new or existing.

**Named** — set `artifact_storage_bucket` to a bucket you created. The grant is bound on that
bucket rather than on the project, and drops `storage.buckets.update` and `storage.buckets.delete`
entirely: Ringleader can read and write objects in it and cannot create, reshape or delete a
bucket at all. Its location, its lifecycle rules and its **default encryption key** stay yours.

That last one is the point. Set the bucket's default encryption to a key in your own Cloud KMS
and every payload lands under it; the write is byte-identical and there is nothing on Ringleader's
side to configure. Ringleader **reads** the bucket's default-encryption configuration and its
location and reports both back on the `Storage` object, so "are these transcripts under our own
key, in our own region" is a question you can answer without asking us. Reading is all it does
with them: it never sets a key and never adds an envelope of its own.

`storage.buckets.get` is granted in **both** widths for exactly that reason. Without it the
destination still works and the status can only say `unknown`, which is the answer this feature
exists to stop having to give.

### Switching between the widths later

**Terraform handles both directions.** The bindings are conditional on which width you chose, so a
`terraform apply` after changing `artifact_storage_bucket` destroys the ones the other width made.
Read the plan, as always.

**The script narrows in one direction only, and you finish the other by hand.** Re-running
`onboard.sh` with `ARTIFACT_STORAGE_BUCKET` set removes the project-level bindings a previous
managed run made, so narrowing really narrows — and it stops rather than reporting success if it
cannot. Going the other way it cannot help you: with `ARTIFACT_STORAGE_BUCKET` now empty the script
no longer knows which bucket to unbind, so the grant on the bucket you named **stays** until you
remove it:

```bash
gcloud storage buckets remove-iam-policy-binding gs://<the bucket you had> \
  --member "serviceAccount:<the SA you onboarded with>" \
  --role "projects/<project>/roles/<your artifact_storage_role_id>"
```

Both placeholders are whatever you onboarded with, not necessarily the defaults: the account is
`sa_account_id` / `SA` (`ringleader-workstations@<project>.iam.gserviceaccount.com` unless you
changed it) and the role is `artifact_storage_role_id` / `ARTIFACT_STORAGE_ROLE`
(`ringleaderArtifactStorage` unless you changed it). `terraform output roles_granted` and
`verify.sh` both print what you actually have.

`verify.sh` cannot see that one either — a bucket-scoped binding is not in the project's IAM
policy — so it is worth doing at the time rather than discovering later.

### What is deliberately withheld

- `storage.buckets.setIamPolicy` and `storage.objects.setIamPolicy` — nothing in this onboarding
  may **grant** authority. It is the same rule that keeps the service accounts Ringleader creates
  with its always-granted role, the egress gateway's and `rl-box-noroles`, role-less by
  construction.
- `storage.hmacKeys.*` — an HMAC key is a long-lived static credential, and this onboarding is
  keyless throughout.
- `storage.buckets.list` — Ringleader addresses buckets it already knows the name of. Listing
  them would enumerate every bucket name in the project for no feature.

### What you hand back

`artifact_storage_grant` (`managed` or `named`) becomes the `Storage` object's `spec.grant`. On
the named width `artifact_storage_bucket` becomes its `spec.bucket`; on the managed width
Ringleader names the bucket itself, so ask it what it created rather than guessing.

## Optional: flow logs for the subnets

VPC Flow Logs record samples of the traffic on a subnet: source and destination, ports, bytes, and
the VM at each end. Compliance scans such as Security Command Center's flow log settings check,
which follows CIS Google Cloud Foundations Benchmark 3.8, expect them on every subnet. A subnet can
carry its own flow log setting, so this onboarding can turn them on for the subnets it creates.

Flow logs are off by default, because they cost money and Ringleader does not use them. To turn
them on, set one variable and apply again:

```hcl
create_flow_logs = true
```

The apply changes the subnets in place and replaces none of them. If you bring your own subnet
(`create_network = false`), the plan refuses the switch, because there is no subnet here to log.

On the gcloud path, set `CREATE_FLOW_LOGS=true` for the run of `network-landing-pad.sh` that creates
the subnets. The script cannot change a subnet it already created, so update an existing subnet in
place. Those names carry `NAME_PREFIX`; substitute yours if you set one. Run this for
`ringleader-workstations`, and again with `ringleader-gateway` and
`ringleader-governed` if you created them:

```bash
gcloud compute networks subnets update ringleader-workstations --project <p> --region <r> \
  --enable-flow-logs --logging-aggregation-interval=interval-5-sec \
  --logging-flow-sampling=1.0 --logging-metadata=include-all
```

Both paths log every subnet they create with the settings that check asks for,
the Terraform module's `additional_regions` included: 5-second aggregation, every sampled log entry
kept, and all metadata. Google chooses which packets to sample, and that is not a setting.

**Where the records go.** Into Cloud Logging in this project, as the log
`compute.googleapis.com/vpc_flows`. The project's `_Default` log bucket keeps them for 30 days. To
keep them for a year, extend that bucket's retention:

```bash
gcloud logging buckets update _Default --project <p> --location=global --retention-days=365
```

That changes the retention of every log in the bucket, not only flow logs, and it applies going
forward rather than to logs already gone.

**What it costs.** Google bills flow logs as network telemetry: $0.25 per GiB generated for the
first 10 TiB a month, and a one-time $0.25 per GiB to store them in a log bucket, which covers their
first 30 days. Each GiB you keep past 30 days costs $0.01 a month. The volume grows with the traffic
your workstations send.

**Who can read them.** No role this onboarding grants Ringleader carries a Cloud Logging permission.
Two grants can still reach the records:

- `roles/iam.serviceAccountUser` lets Ringleader run a workstation as any service account in the
  project. A service account that can read logs, such as a default compute service account that
  still holds `roles/editor`, lets it read them too.
- With `enable_workstation_identities` on, which is the default,
  `roles/resourcemanager.projectIamAdmin` can grant any role in the project, one that reads logs
  included.

Both are reasons this onboarding asks for a project dedicated to Ringleader workstations.

## Address ranges: declare the block, do not inherit one

This module carves every subnet out of one `/16`, and **it will not guess which one**:

```hcl
network_cidr = "10.80.0.0/16"   # a NEW landing pad
network_cidr = "10.60.0.0/16"   # what this module created BEFORE it derived anything
```

| | `subnet_cidr` | `governed_subnet_cidr` | `gateway_subnet_cidr` |
|---|---|---|---|
| `network_cidr = "10.80.0.0/16"` | `10.80.0.0/20` | `10.80.224.0/20` | `10.80.240.0/24` |
| `network_cidr = "10.60.0.0/16"` | `10.60.0.0/20` | `10.60.224.0/20` | `10.60.240.0/24` |

The second row is byte for byte what the three variables used to default to, so **if you have
already applied this module, declare `10.60.0.0/16` and the plan is a no-op** — nothing is
renumbered and the one line is the whole migration.

For a new landing pad take `10.80.0.0/16`. GCP's block is `10.80`–`10.89`, clear of the AWS
module's `10.60`–`10.69` and the Azure module's `10.70`–`10.79`; the old defaults sat inside
AWS's, so a customer who onboarded both clouds on the documented happy path held two networks a
VPN or an interconnect could never join. One `/16` covers every region — a GCP VPC is global —
and the rest of the block is yours for a second project.

**Why you are asked rather than defaulted.** A subnet's `ip_cidr_range` is force-new, and
Terraform cannot tell a first apply from a hundredth. Moving the default silently would destroy
the subnet every existing workstation sits in; keeping it would leave the overlap in place. The
AWS and Azure modules refuse silence for the same reason, through their `region_indexes` maps.

Bringing your own IPAM? Set `network_cidr` to your range and the three subnets follow it, or
override any of them individually. `additional_regions` is always yours to allocate — nothing
derives it — so keep those ranges inside the same `/16`.

## More than one region

A GCP VPC is a **global** resource whose subnets are regional, and instances in any region
reach each other on internal addresses with no peering. So a second region is one more
subnet in the same VPC, and one proxy VM can serve all of them. (This is materially cheaper
than AWS or Azure, where a second region means a second network and an inter-region link.)

```hcl
additional_regions = {
  "europe-west1"    = "10.80.16.0/20"
  "asia-southeast1" = "10.80.32.0/20"
}
```

Ranges must not overlap, and GCP refuses an overlapping subnet — so a mistake fails the apply
rather than breaking routing later. Nothing derives these from `network_cidr`, so keep them
inside whichever `/16` you gave it and clear of the two egress-control ranges at its top. Each region also gets its own Cloud Router and Cloud NAT,
because both are regional and a subnet without them comes up unable to reach Ringleader.

**Pin the proxy and the workstations it serves to the same zone.** Traffic between two VMs in
one zone is free on GCP, and traffic between two zones of one region costs $0.01/GiB, charged to the
sender. At 10 TB/month that misplacement costs about $100, more than the `e2-standard-2` the proxy
runs on. A namespace admin sets the workstations' `zone` in the CloudIdentity's
`spec.defaultProviderConfig`, or in its `spec.overrideProviderConfig` so that it wins over a zone a
workstation sets. [Setting these values on a CloudIdentity](#setting-these-values-on-a-cloudidentity)
shows one.

One trap worth naming: on GCP, *all* traffic to or from an **external** IPv4 address leaves the
zone regardless of destination. So a workstation reaching its proxy by public address pays
inter-zone rates while sitting right next to it — use internal addressing between them.

## Serving a second organization

One GCP project can hold the workstations of several Ringleader organizations. Nothing about the
trust is shared: each organization gets its own issuer URL and its own subject, so a token minted
for one is refused by the other's provider.

> **Sharing a project is not a boundary between the two, and nothing below makes it one.** This
> onboarding grants Ringleader the authority to manage workstations throughout the project, and
> that authority is not divided per organization. Every role it binds is project-wide:
> `roles/compute.instanceAdmin.v1` and `roles/iam.serviceAccountUser` have no switch at all, the
> second because a GCE workstation that proves its identity with an instance identity assertion cannot come up
> without an attached service account, and the `actAs` it gives reaches *any* service account in
> the project. So one organization's Ringleader
> can delete or stop the other's workstations, or attach the other's onboarding account to a
> workstation of its own and use everything that account can.
>
> What this section gives you is a second apply that works: names that do not collide, and grants
> narrowed where they can be narrowed. It does not give you isolation, and a project is not where
> this product draws a tenancy boundary. **A project per organization is the answer, and it is what
> this onboarding asks for anyway.**
>
> If you share one regardless, decline the two grants that widen it furthest, in both
> organizations. `enable_workstation_identities = false` (`WORKSTATION_IDENTITIES=0`) drops
> `roles/resourcemanager.projectIamAdmin`, which can grant any role in the project to any
> principal. `enable_egress_control = false` (`EGRESS_CONTROL=0`) drops project-wide authority over
> firewall rules and routes, which one organization could otherwise use to add a low-priority allow
> that silently defeats every egress policy in the VPC while Ringleader goes on reporting them
> enforced. Both cost the features they name.

What the second apply does need is its own **names**. Everything below is unique within the
project, and every variable that names one defaults to the same constant. Do not change the first
organization's values to make room: renaming a resource a landing pad already carries does not
migrate it, it breaks it.

> **Set the names on the second organization's FIRST command, and read this before you run it.**
> The two routes behave differently, and only one of them protects you. Terraform refuses to create
> a service account or a pool that exists, so a second apply on the defaults fails on the taken
> name and never repoints the first organization's trust. It does not stop before it builds
> anything, though: the VPC, its subnets, the router and Cloud NAT are an independent branch of the
> graph, so they are created in the same wave and the apply is half done when it stops. Clean that
> up with `terraform destroy` rather than by discarding the state, which orphans the network and a
> Cloud NAT that bills by the hour. `onboard.sh` is written to be re-runnable and does the
> opposite: it reuses the service
> account and the pool it finds, then **updates the existing OIDC provider's issuer, audience and
> subject condition** to the second organization's. The first organization's tokens stop being
> accepted from that moment: they are refused at the provider and never reach the service account,
> whose binding for the first organization is left behind doing nothing. There is no error, and we
> cannot repair it for you.

Set these on the second and later applies:

| What | Terraform | `gcloud` scripts | Why |
|---|---|---|---|
| The onboarding service account | `sa_account_id` | `SA` | a service account id is unique per project |
| The workload identity pool | `pool_id` | `POOL` | a pool id is unique per project |
| The role for the role-less service accounts Ringleader creates | `identity_role_id` | `IDENTITY_ROLE` | a custom role id is unique per project. Always granted, and separate from `enable_workstation_identities` |
| The egress control role | `egress_role_id` | `EGRESS_ROLE` | as above |
| The artifact storage roles | `artifact_storage_role_id` | `ARTIFACT_STORAGE_ROLE` | as above. It names both roles: the second is that id with `Provision` appended |
| The landing pad's resources | `name_prefix` | `NAME_PREFIX` | the VPC, its subnets, the router, the NAT and the firewall rules are all unique per project |
| The address range | `network_cidr` | `CIDR` | two organizations on one range cannot both be reached from one network of yours |
| Artifact storage's bucket names, if you keep the managed width | `artifact_storage_bucket_prefix` | `ARTIFACT_STORAGE_BUCKET_PREFIX` | the managed grant is bounded by a bucket-name pattern, which is project-wide without it |
| Per-workstation identities, which you should decline in a shared project | `enable_workstation_identities = false` | `WORKSTATION_IDENTITIES=0` | it grants `roles/resourcemanager.projectIamAdmin`, which can grant any role in the project to any principal |

**A deleted pool keeps its id for 30 days**, which matters because a first attempt that failed
partway is exactly when someone deletes and retries. The id is soft-deleted rather than gone. On
Terraform, re-applying with it fails until the window closes, so either pick a different `pool_id`
or undelete the one you have first (`gcloud iam workload-identity-pools undelete <id> --project
<project> --location global`). `onboard.sh` undeletes it for you and says so.

**`provider_id` needs no override.** A provider id is unique only within its pool, so once
`pool_id` differs the providers cannot collide.

**`name_prefix` is not optional here.** `create_network` is on by default and the VPC is named
`<name_prefix>-vpc`, so the default path collides even if you set every identity name above. This
is the one place GCP differs from Azure, where the landing pad's resources live in a resource group
and a second organization with its own group needs nothing.

**Artifact storage is the grant over your DATA that is bounded by a name pattern rather than by a
scope**, which is why it needs its own answer here.
`enable_artifact_storage` is on by default and takes the *managed* width unless you name a bucket.
That width conditions the role on `resource.name.startsWith("projects/_/buckets/ringleader-")`, so
on the default each organization's service account is permitted to reach every Ringleader-named
artifact bucket in the project, including the other organization's. Those buckets hold sealed
agent-session transcripts and workflow file outputs. Renaming anything else does not narrow it.

Three ways to narrow it, and the first is the one to reach for:

- **`artifact_storage_bucket_prefix`** (`ARTIFACT_STORAGE_BUCKET_PREFIX`), a label of your own.
  The condition then admits only `ringleader-<label>*`, so neither organization's *artifact-storage
  binding* reaches the other's buckets. Read that bound for what it is: it narrows one binding, and
  the project-wide `actAs` above is a separate path to the same buckets. It defaults to empty, which is today's wider bound.
  It is exactly eight lowercase letters or digits, and the fixed length is the point: the condition
  is a prefix match, so `acme` would admit every `acmedev` bucket while two labels of the same
  length can never overlap. The first eight characters of your organization id are a good choice. Name the bucket in each `Storage` object
  `ringleader-<label>...` to match: Ringleader is not told the label, so a bucket named otherwise is
  one the grant cannot reach.
- **`artifact_storage_bucket`** (`ARTIFACT_STORAGE_BUCKET`) takes the narrow width instead, binding
  the grant to one bucket you created and dropping every bucket-management action.
- **`enable_artifact_storage = false`** (`ARTIFACT_STORAGE=0`) declines the grant, and payloads
  stay in a bucket Ringleader owns.

**Both organizations need a label for this to separate them, which makes it the one item here that
is not "set it on the second apply".** A label on the second alone narrows the second's grant and
leaves the first's reaching every bucket named `ringleader-*`, including the second's. And narrowing
a pad that has already applied only works if its buckets already carry its label, because the grant
stops matching anything named otherwise. So decide the labels before the first organization
onboards; retrofitting one means renaming buckets, and `Storage.spec.bucket` cannot be changed after
the object is created.

**One authority stays project-wide whatever you set: creating a bucket.** A bucket create is
authorized against the project, and an IAM condition on the resource name cannot match a bucket
that does not exist yet, so the second custom role holds `storage.buckets.create` unconditioned.
It carries nothing else, so it cannot read, change or delete any bucket, new or existing.

**Both `gcloud` scripts take every name above.** `onboard.sh` takes the identity and role names,
and `network-landing-pad.sh` takes `NAME_PREFIX`, which names the VPC, its three subnets, the
router, the NAT and the five firewall rules. The network TAGS are deliberately not prefixed:
Ringleader sets those itself, and a renamed tag is a rule that admits nobody.

## What you return to Ringleader

| Value | Where it goes |
|---|---|
| **target service account email** | the identity Ringleader impersonates |
| **project id** | where your workstations run |
| **workload identity provider** (`//iam.googleapis.com/projects/…/providers/…`) | the token-exchange audience |
| **subnet self-link** (only if you created a network) | the subnet Ringleader attaches NICs to |
| **gateway subnet self-link** (only if you reserved one) | nothing — do not hand this back. On GCP the gateway VM runs in the *workstations'* subnet, and `Edge.spec.subnet` is refused here |
| **governed subnet self-link** (only if you turned it on) | an optional range for the governed fleet. GCP governs by network tag, so this is organizational rather than required |
| **`artifact_storage_grant`** (`managed` or `named`) | the `Storage` object's `spec.grant`, if you want payloads in a bucket of yours |
| **`artifact_storage_bucket`** (named width only) | that object's `spec.bucket`. On the managed width Ringleader names the bucket itself |

### Setting these values on a CloudIdentity

A CloudIdentity is the Ringleader object a namespace admin writes to say how that namespace's
workstations run in your project. Its `spec.defaultProviderConfig` fills in a value a workstation
leaves out, and its `spec.overrideProviderConfig` sets a value that wins over the workstation's own.
By default a namespace member cannot set the subnet, zone or network tags on a workstation, so they
go here. With no `selector`, a CloudIdentity applies to every GCP workstation in its namespace:

```yaml
apiVersion: core.ringleader.dev/v1
kind: CloudIdentity
metadata:
  name: gcp
  namespace: team-a
spec:
  provider: gcp
  cloudAccountRef: <your CloudAccount's name>
  defaultProviderConfig:
    gcp:
      subnetwork: <the subnet self-link>
      zone: us-central1-a   # a zone in the subnet's region
```

`cloudAccountRef` names the CloudAccount, the Ringleader object that holds the target service
account email and the workload identity provider from the table above.

Each workstation takes its settings from one CloudIdentity: the one with the highest `priority`
among those that select it. Some values belong on only some workstations, such as the
`ringleader-secondary-ssh` tag. For those, write a second CloudIdentity with a higher `priority`
that selects them by a label you choose. Repeat in it every value the first one sets, because only
one CloudIdentity applies:

```yaml
apiVersion: core.ringleader.dev/v1
kind: CloudIdentity
metadata:
  name: gcp-secondary-ssh
  namespace: team-a
spec:
  provider: gcp
  cloudAccountRef: <your CloudAccount's name>
  priority: 10
  selector:
    matchLabels:
      ssh-port: secondary
  defaultProviderConfig:
    gcp:
      subnetwork: <the subnet self-link>
      zone: us-central1-a
      networkTags: [ringleader-workstation, ringleader-secondary-ssh]
```

A workstation labeled `ssh-port: secondary` then carries both tags. One without the label takes the
first CloudIdentity's values.

## Revoking

```bash
cd gcloud
./revoke.sh          # non-destructive: delete the WIF pool, keep the SA (ready to re-trust)
FULL=1 ./revoke.sh   # also delete the SA
```

(Terraform: `terraform destroy`.)

More detail: <https://docs.ringleader.dev/cloud-onboarding/gcp/>.
