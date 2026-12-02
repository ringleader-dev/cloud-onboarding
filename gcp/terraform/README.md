# GCP onboarding — Terraform module

A reusable module that creates, in one of your projects: a least-privilege
service account, three predefined roles, a small custom role, and a **Workload Identity Pool +
OIDC provider** trusting Ringleader's per-org issuer — plus, optionally, a
network landing pad (egress via Cloud NAT; inbound SSH only from the CIDRs you name,
and a **secondary SSH port** only if you ask for one).

The three predefined roles are `roles/compute.instanceAdmin.v1`, `roles/compute.networkUser` and
`roles/iam.serviceAccountUser`. The last one is required, not optional: a workstation VM
runs as a service account (the one its CloudIdentity names, a role-less one Ringleader
creates, or the project's default compute one when the project refuses that create) and
attaching one needs `actAs`. See
[`../README.md`](../README.md#which-service-account-each-vm-runs-as).

It declares **no provider block**, so you can reference it from your own
Terraform. A ready-to-apply root is in [`examples/standalone/`](examples/standalone/).

## Inputs

| Variable | Default | Purpose |
|---|---|---|
| `project_id` | — (required) | Project Ringleader manages VMs in. |
| `ringleader_issuer_url` | — (required) | Ringleader's issuer origin, e.g. `https://oidc-app.ringleader.dev` (no trailing slash). |
| `org_uid` | — (required) | Your Ringleader organization id (RFC-4122 UUID). |
| `sa_account_id` | `ringleader-workstations` | Account id of the onboarding SA. |
| `sa_display_name` | `Ringleader Workstations` | Display name of the onboarding SA. |
| `pool_id` | `ringleader` | WIF pool id. |
| `provider_id` | `oidc` | WIF provider id. |
| `enable_workstation_identities` | **`true`** | Let Ringleader **create** a per-user SA and bind roles to it (workstations run as a service account either way). Grants `roles/resourcemanager.projectIamAdmin`, which can grant any role in the project to anyone, including `roles/owner` to itself — the broadest grant here, and the reason this onboarding wants a dedicated project. Set `false` in a shared one. |
| `create_network` | **`true`** | Create a VPC + subnet + Cloud NAT (egress out; inbound SSH from `ssh_source_ranges`, plus Ringleader's own rule for its workstations). Cloud NAT bills per hour and per GB. Set `false` if you already have a subnet. |
| `ssh_source_ranges` | `[]` | CIDRs allowed to reach the VMs carrying `workstation_network_tag` on **TCP 22**. Empty creates **no rule of your own**. Ringleader writes its own rule admitting TCP 22 and 2222 from any address to the workstations it creates. Set this to reach other VMs, or to keep your engineers' CIDRs working when Ringleader cannot write that rule. |
| `workstation_network_tag` | `ringleader-workstation` | Network tag the inbound-SSH rule targets. Ringleader puts `ringleader-workstation` on a workstation when neither the workstation nor its CloudIdentity sets `networkTags`. If you change this tag, or set a list, put this tag in the CloudIdentity's `networkTags`, as [Setting these values on a CloudIdentity](../README.md#setting-these-values-on-a-cloudidentity) shows. |
| `secondary_ssh_source_ranges` | `null` | CIDRs for the **secondary SSH port** (TCP 2222) that some workstation types run their own SSH daemon on. Unset **mirrors `ssh_source_ranges`**. `[]` creates no rule for the port. You do not supply the port number. |
| `secondary_ssh_network_tag` | `ringleader-secondary-ssh` | Network tag that rule targets. Put it in the `networkTags` of the CloudIdentity that selects the workstations needing the port, **alongside** `workstation_network_tag`, never instead of it. |
| `name_prefix` | `ringleader` | Prefix for the landing pad's resource names. Change it only if those names are already taken in the project; the default reproduces the names this module has always used. |
| `allow_internal_traffic` | **`true`** | Let workstations reach **each other** (tcp/udp/icmp from the workstation subnet ranges). The one default that widens rather than grants: `false` means a compromised box cannot scan its neighbours. Never admits anything from outside the subnets. It does not reach `<name_prefix>-allow-gateway`, which admits workstations to the egress gateway VM — that rule is what keeps hostname-level egress control working rather than a posture choice, so it follows no switch. |
| `region` | `us-central1` | Region for the optional network's first subnet, router and NAT. |
| `network_cidr` | **none — required with a landing pad** | The `/16` every subnet below is carved out of. There is deliberately no default: a subnet's range is force-new, so guessing would destroy the subnet your workstations are in. `10.80.0.0/16` for a new landing pad (GCP's block is `10.80`–`10.89`, clear of AWS's `10.60`–`10.69` and Azure's `10.70`–`10.79`); `10.60.0.0/16` reproduces what this module created before it derived anything, so an existing landing pad plans as a no-op. |
| `subnet_cidr` | `null` → first `/20` of `network_cidr` | Primary range for the optional subnet. An override; unset it follows `network_cidr`. |
| `additional_regions` | `{}` | More regions in the **same global VPC**, as `region => subnet CIDR`. Each also gets its own Cloud Router and Cloud NAT, since both are regional. GCP refuses overlapping ranges, so a mistake fails the apply. Nothing derives these from `network_cidr` — keep them inside it. |
| `enable_egress_control` | **`true`** | Let Ringleader manage the firewall rules an egress policy compiles to, **and** the static route that steers traffic at the DNS / HTTPS proxy. Grants a **custom role** with `compute.firewalls.*`, `compute.routes.*`, `compute.networks.updatePolicy` and `compute.addresses.*` (fourteen permissions), deliberately not `roles/compute.securityAdmin`, which reaches further. Restricts nothing until you declare a policy. Also lets Ringleader write the firewall rule that admits SSH to its workstations. GCP-native FQDN filtering is a separate, documented opt-in; see `gcp/README.md`. |
| `egress_role_id` | `ringleaderEgressControl` | Id of that custom role. GCP reserves a deleted custom-role id for 7 days, so a quick re-apply after a destroy may need a different one. |
| `enable_artifact_storage` | **`true`** | Let Ringleader hold artifact payloads — sealed agent-session transcripts, workflow file outputs, files a box publishes — in a bucket in **this project** rather than in Ringleader's own. Grants a **custom role** with `storage.buckets.get` and `storage.objects.*`, plus `storage.buckets.update`/`delete` on the managed width, bound by an IAM **condition** to buckets named `ringleader-*`. Never `setIamPolicy`, never `hmacKeys.*`, never `buckets.list`. Writes nothing until a Ringleader namespace declares a `Storage` naming a bucket. |
| `artifact_storage_bucket` | `""` (managed) | Name a bucket **you** created and the grant narrows to object access on that one bucket, bound on the bucket rather than on the project, with no bucket create, update or delete at all — its location, lifecycle and default encryption key stay yours. Empty takes the managed width, where Ringleader creates and converges its own `ringleader-*` buckets. |
| `artifact_storage_bucket_prefix` | `""` | on the managed width, a short label of yours that those buckets must carry in their name, so the IAM condition admits only `ringleader-<label>*` instead of every `ringleader-*` bucket in the project. Empty keeps the wider bound. Set it when one project serves several Ringleader organizations. It bounds what the grant reaches, not what may be created: `storage.buckets.create` cannot carry a name condition |
| `artifact_storage_role_id` | `ringleaderArtifactStorage` | Id of that custom role; the managed width derives a second, `…Provision`, holding `storage.buckets.create` alone. Two roles because bucket creation authorizes against the **project** and so cannot carry the name condition. GCP reserves a deleted custom-role id for 7 days. |
| `create_gateway_subnet` | **`true`** | Carve an empty range and leave it empty. Unlike AWS and Azure, **nothing is placed in it**: on GCP the steering route is scoped by network tag and the DNS / HTTPS proxy VM carries none, so Ringleader runs it in the workstations subnet and refuses `Edge.spec.subnet`. Costs nothing; keeps the addressing aligned with the other two clouds. |
| `create_governed_subnet` | `false` | Reserve a subnet for the workstations that proxy governs. **Off by default, and the one switch that differs from the AWS and Azure modules**: on GCP the steering route is scoped by network tag, so a box is governed by its tag and an untagged neighbour is untouched. See `gcp/README.md`. |
| `gateway_subnet_cidr` | `null` → 241st `/24` of `network_cidr` | Its range. An override; unset it follows `network_cidr` and sits well clear of `subnet_cidr` so growing that one does not collide. |
| `governed_subnet_cidr` | `null` → 15th `/20` of `network_cidr` | The governed subnet's range, when `create_governed_subnet` is on. An override; unset it sits immediately below the gateway range. |
| `create_flow_logs` | `false` | Turn on VPC Flow Logs for every subnet this module creates, `additional_regions` included, with the settings Security Command Center's flow log settings check asks for: 5-second aggregation, every sampled log entry kept, all metadata. That check follows CIS Google Cloud Foundations Benchmark 3.8. **Off by default**, because Google bills flow logs per GiB generated and stored. The records go to Cloud Logging in this project, and its `_Default` bucket keeps them 30 days. Needs `create_network`. See `gcp/README.md` for keeping them longer and for who can read them. |
| `gateway_management_source_ranges` | `null` | CIDRs allowed to reach the **egress gateway VM** on the management ports. Unset **mirrors `ssh_source_ranges`**, the engineers you already chose, and `[]` closes it. It admits SSH to the appliance itself, so it never widens past that list. By default Ringleader also writes its own rule admitting the forwarded ports. This one admits them only where Ringleader cannot. `[]` does not keep steered workstations off the internet; `spec.inboundManagement: false` on the `Edge` does. From **outside** the VPC it opens nothing while the VM has no external address; from **inside**, or from a network you have joined to this VPC, it is live on apply. You do not supply the ports. |

### Why the gateway needs an INGRESS rule of its own

Every other rule this module writes is about your workstations. `gateway_management_source_ranges`
is about the **appliance**, and it exists because of an asymmetry between the clouds.

Ringleader steers a governed workstation with a `0.0.0.0/0` static route scoped to that box's
network tag. A default route is destination-keyed and stateless, so it also carries the **reply**
to a connection the box never opened: an SSH segment arriving on the workstation's own address is
answered towards the gateway rather than back the way it came, and the session never establishes.
Egress keeps working; only inbound is gone. Nothing in the guest can repair it — a guest routing
table does not participate in VPC routing, which is the same property that stops the box's root
defeating the chokepoint — and the gateway cannot forward the reply either, because it is sourced
from the box's **internal** address. So the management connection has to terminate **at the
gateway**.

By default Ringleader makes that admission itself: on GCP it writes a VPC ingress rule in **your**
project, from any address, targeting a network tag only its gateway VMs carry. The gateway keeps the
caller's source address, so a steered workstation's own SSH rule still decides who may open it.
This variable adds the landing pad's own rule beside it. That rule admits your ranges to the
appliance's sshd on 22, and to the forwarded ports where Ringleader cannot write its own rule.

It **follows `ssh_source_ranges`** rather than asking again, because it is not a second decision
about who your engineers are — it is the first one still being true after a policy steers one of
their boxes. It never widens past that list, and what sits behind it is the appliance's own sshd —
which accepts only the keys Ringleader puts there — plus a port range where nothing listens until
Ringleader forwards a port.

Read the rule as *"these CIDRs may reach the appliance"*, not as *"the internet may not"*: a GCE
ingress rule matches by source range wherever the source sits. From **outside** this VPC it opens
nothing while the VM has no external address, which it takes when it first forwards a port to a
steered workstation. From **inside** it — or from a network you have joined
to it by VPN, Interconnect or peering, or from any range of yours that overlaps `network_cidr` — it
takes effect on apply, which is the case whenever `ssh_source_ranges` are private ranges. Set `[]`
to close it. To keep steered workstations off the internet, set `spec.inboundManagement: false` on
the `Edge`.

## Outputs

`handoff` bundles everything to hand back to Ringleader:
`target_service_account_email`, `project_id`, `workload_identity_provider`, and
`subnetwork_self_link` (when `create_network`).

Also available: `additional_subnetwork_self_links` (keyed by region),
`gateway_subnetwork_self_link` and `gateway_subnet_cidr`. Neither of the last two is handed
back: the gateway VM runs in the workstations subnet here, so the reserved range stays empty
and an allowlist naming it would name nothing. Record them only so a later renumbering does
not collide.

Two are for **audit** and go nowhere near Ringleader: `trusted_subject` (the one subject
this project's provider admits) and `roles_granted` (every role the service account holds,
including the optional ones, so you can check what you granted rather than take it on trust).

## Use as a module

```hcl
provider "google" {
  project = var.project_id
}

module "ringleader" {
  source = "github.com/ringleader-dev/cloud-onboarding//gcp/terraform" # or a local path

  project_id            = var.project_id
  ringleader_issuer_url = "https://oidc-app.ringleader.dev"
  org_uid               = "0192f5bf-af83-7178-8d0a-f1c7aea06bde"

  # Required with a landing pad, and deliberately undefaulted -- see network_cidr below.
  # 10.80.0.0/16 for a new one; 10.60.0.0/16 keeps the ranges an existing pad already has.
  network_cidr = "10.80.0.0/16"
}

output "handoff" {
  value = module.ringleader.handoff
}
```

## Note on the WIF pool soft-delete

`terraform destroy` soft-deletes the pool for 30 days and keeps its id reserved.
Re-applying within that window fails. Either use a new `pool_id`, or undelete the
existing one first:

```sh
gcloud iam workload-identity-pools undelete ringleader \
  --project <your-project> --location global
```
