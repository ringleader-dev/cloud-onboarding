variable "ringleader_issuer_url" {
  type        = string
  description = "Ringleader's OIDC issuer origin, provided by Ringleader, e.g. https://oidc-app.ringleader.dev. No trailing slash."

  validation {
    condition     = can(regex("^https://[^/]+$", var.ringleader_issuer_url))
    error_message = "ringleader_issuer_url must be an https origin with no path or trailing slash."
  }
}

variable "org_uid" {
  type        = string
  description = <<-EOT
    Your Ringleader organization id, provided by Ringleader. A lowercase RFC-4122 UUID.
    Only a Ringleader token carrying sub = org:<org_uid> can federate in.
  EOT

  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.org_uid))
    error_message = "org_uid must be a lowercase RFC-4122 UUID (8-4-4-4-12 hex), as Ringleader gives it to you."
  }
}

variable "role_name" {
  type        = string
  default     = "ringleader-workstations"
  description = "Name of the IAM role Ringleader assumes via AssumeRoleWithWebIdentity. Its ARN is what you hand back to Ringleader."

  validation {
    condition     = can(regex("^[a-zA-Z0-9_+=,.@-]{1,64}$", var.role_name))
    error_message = "role_name must be a valid IAM role name (1-64 chars of [a-zA-Z0-9_+=,.@-])."
  }
}

variable "max_session_duration" {
  type        = number
  default     = 3600
  description = <<-EOT
    Maximum lifetime, in seconds, of the temporary credentials Ringleader mints by assuming
    this role. AWS allows 3600-43200; 3600 is both AWS's default and this module's, so setting
    it changes nothing on an existing role.

    The short ceiling is deliberate: Ringleader re-mints before expiry, so it costs nothing
    and it bounds how long a leaked credential is worth anything.
  EOT

  validation {
    condition     = var.max_session_duration >= 3600 && var.max_session_duration <= 43200
    error_message = "max_session_duration must be between 3600 and 43200 seconds (AWS's own bounds)."
  }
}

variable "permissions_boundary_arn" {
  type        = string
  default     = null
  description = "Optional IAM permissions boundary to attach to the onboarding role, for accounts that require one."
}

# --- Restrict the role to specific regions ------------------------------------

variable "allowed_regions" {
  type        = list(string)
  default     = []
  description = <<-EOT
    Regions the role may act in. Empty (the default) places no region condition -- the role
    can create workstations in any region of this account, since the account is the boundary.
    Set it to the region(s) you configure on the CloudIdentity (providerConfig.aws.region) to
    bound the role to exactly those.
  EOT
}

# --- Per-workstation runtime identities, instance profiles (on by default) ----

variable "enable_workstation_identities" {
  type        = bool
  default     = true
  description = <<-EOT
    Let a workstation run as an IAM role (to read one bucket, say). On by default; set false
    to opt out.

    It grants the onboarding role iam:PassRole on roles under workstation_identity_path, to
    ec2.amazonaws.com only, so Ringleader can launch a workstation with an instance profile.
    It also lets Ringleader create, tag and delete roles and instance profiles under that
    path, attach managed policies to those roles and detach them, and put an instance profile
    on an existing instance, change it or take it off. It may attach ANY existing managed
    policy, AdministratorAccess included, so this switch can reach anything in the account.
    Use an AWS account dedicated to Ringleader, and in a shared account set this to false.

    Set false and a workstation that runs as a role fails closed with an AccessDenied;
    nothing else is affected.
  EOT
}

variable "workstation_identity_path" {
  type        = string
  default     = "/ringleader-workstations/"
  description = "IAM path of the roles and instance profiles workstations run as, when enable_workstation_identities is set. The onboarding role may pass, create, change and delete roles and instance profiles under this path and nowhere else, so keep roles you do not want Ringleader to change off it."
}

# --- Egress control (on by default) -------------------------------------------

variable "enable_egress_control" {
  type        = bool
  default     = true
  description = <<-EOT
    Let Ringleader manage the security groups that restrict where your workstations may
    connect. On by default; set false to opt out.

    It grants two sets of writes, both bounded to the VPCs in egress_vpc_ids and to
    allowed_regions if set. It also grants two reads, and the Elastic IP actions for reserving
    the gateway's own address, which Ringleader does not use yet. The reads and the Elastic IP
    actions take the region bound alone: neither read can be scoped to a VPC, and an Elastic IP
    belongs to no VPC when it is allocated.

    The two sets of writes are:

      - security-group actions, for the object each compiled policy becomes. Ringleader makes
        one group per distinct policy and attaches it to the workstations carrying that
        policy, so a fleet sharing a policy costs one group -- which matters, because AWS caps
        an ENI at 5 security groups and a region at 2,500. The three ingress actions are for
        the DNS / HTTPS proxy VM, whose own group has to admit workstation traffic. The third lets a
        later build stamp a rule an earlier build wrote without one as Ringleader's own, so that it
        can then revoke that rule and leave the rest alone; it replaces a rule's description text
        and cannot add, remove or widen a rule. It is granted now because a landing pad is applied
        once, in your own account, so adding an action later costs a second apply.
      - subnet and route-table actions, which is how a workstation's traffic is made to arrive
        at that proxy. An AWS route table is per subnet, so per-policy steering needs a subnet
        per policy.

    ec2:ModifyNetworkInterfaceAttribute, bounded the same way, does double duty: moving a
    running workstation between security groups, and clearing the source/destination check on
    the proxy's own interface, without which AWS silently drops every packet it forwards.

    Read the actions_granted and egress_scope outputs to see exactly what was granted and how
    tightly it is bounded.

    Granting it does not restrict anything on its own: until you declare an egress policy on
    a workstation, the places it can connect to do not change. The same security-group actions
    let Ringleader create its own group admitting TCP 22 and 2222 from any address to the
    workstations it creates. See ssh_source_ranges. It is on by default so that declaring a
    policy later does not need a second onboarding pass.
  EOT
}

variable "enable_artifact_storage" {
  type        = bool
  default     = true
  description = <<-EOT
    Let Ringleader hold artifact payloads -- sealed agent-session transcripts, workflow file
    outputs, files a workstation publishes -- in an S3 bucket in THIS account rather than in
    Ringleader's own. On by default; set false to opt out.

    With it off, those bytes go to a bucket Ringleader owns, which is where they go today.
    Nothing degrades and nothing fails; what you cannot then answer is "which of our data is in
    whose account, under whose key".

    Two widths, and artifact_storage_bucket picks between them:

      - MANAGED (leave artifact_storage_bucket unset). Ringleader creates and converges its own
        buckets here, so their names, lifecycle rules and layout can change without asking you to
        re-apply. Confined by ARN pattern to buckets named ringleader-*, so its bucket and object
        actions reach no bucket you already have. It may also list this account's buckets, which
        shows each bucket's name, region and creation date and nothing inside it.
      - NAMED (set artifact_storage_bucket). You create one bucket, keep its lifecycle and its
        SSE-KMS key yours, and Ringleader gets object access to that one bucket -- with no
        ability to create, reshape or delete a bucket at all.

    In both widths the role may use a KMS key in this account through S3, for the artifact buckets
    alone, so a bucket encrypted with a key of yours works with nothing more to set.

    If the key's policy does not let IAM policies grant access to it, add a statement to the key
    policy that allows this role kms:Decrypt and kms:GenerateDataKey. Give it two conditions:
    kms:ViaService matching s3.*.amazonaws.com, and kms:EncryptionContext:aws:s3:arn matching the
    bucket's ARN or an object in it (arn:aws:s3:::<bucket> and arn:aws:s3:::<bucket>/*). A key
    policy statement needs no IAM policy behind it, so without those conditions the role could use
    the key directly and for any bucket. A key in another account is not covered: using one takes
    that key's policy and a policy of your own on this role.

    Neither width grants s3:PutBucketPolicy or any ACL write, so Ringleader cannot widen its own
    access to this account's storage.

    Granting it does nothing on its own: until a Ringleader namespace declares a Storage object
    naming a bucket, no payload is written here.
  EOT
}

variable "artifact_storage_bucket_prefix" {
  type        = string
  default     = ""
  description = <<-EOT
    A short label of your own that Ringleader's managed artifact buckets must carry in their name,
    narrowing the grant from every bucket named ringleader-* to only those named
    ringleader-<this>*. Empty -- the default -- keeps today's wider bound, so a landing pad that
    does not set it is unchanged.

    Set it when one account serves several Ringleader organizations. The managed width is bounded
    by a name prefix and nothing else, so on the default both organizations' grants reach each
    other's buckets.

    Exactly eight lowercase letters or digits, or empty. The length is fixed on purpose: the bound
    is a PREFIX match, so labels of differing length could overlap -- `acme` would cover every
    `acmedev` bucket -- and two labels of the same length never can. The first eight characters of
    your Ringleader organization id are a good choice.

    BOTH organizations need a label for this to separate them. One set on the second alone narrows
    the second's grant and leaves the first's reaching every bucket named ringleader-*, the
    second's included. Name the bucket on each Storage object ringleader-<label>... to match:
    Ringleader is not told the label, so a bucket named otherwise is one the grant cannot reach.
  EOT

  validation {
    condition     = can(regex("^([a-z0-9]{8})?$", var.artifact_storage_bucket_prefix))
    error_message = "artifact_storage_bucket_prefix must be empty or exactly eight lowercase letters or digits. The length is fixed because the grant's bound is a PREFIX match: two labels of differing length can overlap (acme would cover every acmedev bucket) and two of the same length never can."
  }
}

variable "artifact_storage_bucket" {
  type        = string
  default     = ""
  description = <<-EOT
    The one S3 bucket Ringleader may write artifact payloads to, when you would rather own it
    than let Ringleader create one. Empty -- the default -- takes the managed width instead; see
    enable_artifact_storage.

    Set it to a bucket that already exists in this account. The grant is then bound to that
    bucket's ARN alone and carries no CreateBucket, DeleteBucket or lifecycle write: its region,
    its lifecycle rules and its default encryption stay yours to set, which is the point of this
    width. If that encryption is a KMS key, see enable_artifact_storage for what its key policy
    needs. Hand the same name back to Ringleader as the Storage object's spec.bucket.
  EOT
}

variable "egress_vpc_ids" {
  type        = list(string)
  default     = []
  description = <<-EOT
    VPC ids the egress permissions are confined to, when enable_egress_control is set. The
    security-group actions then apply only to groups in these VPCs.

    Leave it empty and this module uses the VPC it created (create_network = true). If you
    bring your own network, name its VPC here. If you also set allowed_regions, name VPCs in
    those regions: both bounds apply, so a write to a VPC in any other region is refused. Left
    empty with your own network, the permissions are bounded only by allowed_regions, which
    lets Ringleader manage security groups anywhere in those regions. With allowed_regions
    empty too, they are bounded only by the account.
  EOT
}

# --- Network landing pad, on by default (public subnet + internet gateway) ----

variable "create_network" {
  type        = bool
  default     = true
  description = <<-EOT
    Create a minimal VPC + public subnet + internet gateway + security group for workstation
    NICs. On by default; set false and supply your own subnet and security group instead.

    The subnet is public (routed to an internet gateway), which gives a workstation both
    egress to come up and, with a public IP and the security-group rule, inbound SSH. The VPC,
    subnet, gateway and security group are all free; the NAT gateway below is not.
  EOT
}

variable "region_indexes" {
  type        = map(number)
  default     = {}
  description = <<-EOT
    Which /16 each region's landing pad takes, as region => index. The VPC gets
    10.(60 + index).0.0/16 and every subnet below is carved out of it.

    REQUIRED whenever create_network is set and you have not set vpc_cidr, even for one region:

      region_indexes = {
        "us-east-1" = 0
      }

    Index 0 is 10.60.0.0/16, the range this module has always created, so naming your current
    region at 0 keeps every range you have. The declaration is what buys the enforcement: there
    is no signal in a fresh Terraform state that says "this is the second region", so a module
    that accepted silence would hand a second apply the first one's range without a word. Naming
    them is the signal.

    Onboarding a SECOND region: add it to the map and use the SAME map in BOTH regions' tfvars.

      region_indexes = {
        "us-east-1" = 0
        "eu-west-1" = 1
      }

    The module looks up the region it is actually applying in, so the two VPCs take
    10.60.0.0/16 and 10.61.0.0/16 whichever order you apply them in and whichever tfvars file
    you reach for. Copy a tfvars file to a second region and forget to extend the map and the
    plan FAILS, naming the region -- rather than silently taking 10.60.0.0/16 twice. Two
    regions cannot share an index either; the map is refused.

    That matters because an AWS VPC is regional: a second region is a second VPC, joining them
    later needs an inter-region Transit Gateway, and a Transit Gateway cannot route overlapping
    CIDRs. Two regions applied on one range can never be peered and the only fix is to renumber
    and re-onboard.

    What it still cannot catch, because Terraform cannot read another region's state: an
    operator who REPLACES an entry rather than adding one, moving a region onto an index
    another region already holds in a state this apply cannot see. Keep one map, shared.

    Indexes are 0-9, i.e. 10.60.0.0/16 through 10.69.0.0/16. The ceiling keeps this module
    clear of the Azure module's 10.70.0.0/16 block, so onboarding both clouds does not overlap
    them either. Past ten regions, or on your own IPAM, set vpc_cidr instead -- it overrides
    all of this, and then the allocation is yours to keep distinct.
  EOT

  validation {
    condition     = length(var.region_indexes) == length(distinct(values(var.region_indexes)))
    error_message = "region_indexes must give every region a DISTINCT index; two regions sharing one index is exactly the overlap this variable exists to prevent."
  }

  validation {
    condition     = alltrue([for i in values(var.region_indexes) : floor(i) == i && i >= 0 && i <= 9])
    error_message = "region_indexes values must be whole numbers 0-9, which allocate 10.60.0.0/16 through 10.69.0.0/16. Set vpc_cidr to bring your own range instead."
  }
}

variable "vpc_cidr" {
  type        = string
  default     = null
  description = <<-EOT
    CIDR for the optional VPC. One region's worth.

    Unset -- the default -- derives it from region_indexes: 10.(60 + index).0.0/16, which is
    10.60.0.0/16 for a single region and is what this module has always created. Set it to
    bring your own range, and then you own keeping every region distinct; see region_indexes
    for why that matters.
  EOT

  validation {
    condition     = var.vpc_cidr == null || can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a CIDR block, e.g. 10.60.0.0/16."
  }
}

variable "subnet_cidr" {
  type        = string
  default     = null
  description = <<-EOT
    CIDR for the optional workstations subnet. Unset -- the default -- takes the first /20 of
    vpc_cidr, which is 10.60.0.0/20 on the default VPC range. Set it only to override; it must
    sit inside vpc_cidr.
  EOT

  validation {
    condition     = var.subnet_cidr == null || can(cidrhost(var.subnet_cidr, 0))
    error_message = "subnet_cidr must be a CIDR block, e.g. 10.60.0.0/20."
  }
}

variable "availability_zone" {
  type        = string
  default     = null
  description = "AZ for the optional subnets (default: the first AZ in the provider's region). The workstations and gateway subnets share it, because AWS charges for cross-AZ traffic in both directions."
}

variable "ssh_source_ranges" {
  type        = list(string)
  default     = []
  description = <<-EOT
    CIDRs allowed to reach workstations on TCP 22, when create_network is set. Empty (the
    default) creates no inbound rule of your own.

    Ringleader has no bastion and no SSH tunnel: `rl shell`, `rl tmux`, port-forwards and
    VS Code Web all dial the workstation on 22. Ringleader attaches its own security group to
    the workstations it creates, admitting TCP 22 and 2222 from any address.
    enable_egress_control is what lets Ringleader create that group. List CIDRs here to reach
    the other instances in the workstation security groups, or to keep your engineers able to
    reach a workstation when Ringleader cannot create its group. Such a workstation reports
    SSHAdmissionMissing. 0.0.0.0/0 is accepted but is a decision, not a default.
  EOT
}

variable "secondary_ssh_source_ranges" {
  type        = list(string)
  default     = null
  description = <<-EOT
    CIDRs allowed to reach the secondary SSH port (TCP 2222) on the workstations security
    group, when create_network is set.

    Unset -- the default -- mirrors ssh_source_ranges, on the reasoning that if you opened 22
    to your engineers you almost certainly want 2222 open to the same people. Set it to []
    to create no rule for the port, or to a narrower list to open it to fewer. Ringleader's own
    group admits 2222 either way. See ssh_source_ranges.

    Some Ringleader workstation types run their own SSH daemon on that port inside the
    instance, beside the instance's own sshd on 22, and `rl shell` dials it instead of 22 for
    those. Others never use it, and for those the rule is harmless.

    Like the rule for 22, this applies to every instance in the workstations security group.
    Give the workstations that need the port a security group of their own if that is too
    broad.

    The port itself is not a variable: Ringleader fixes it, and this module supplies it.
  EOT
}

variable "create_nat_gateway" {
  type        = bool
  default     = true
  description = <<-EOT
    Create a NAT gateway and a private route table, so anything on this VPC without a public
    IP still has egress -- a workstation created with providerConfig.aws.assignPublicIp:
    false, or the gateway subnet below (which requires it).

    This is the one default that costs money: a NAT gateway bills per hour plus data
    processing, whether or not anything uses it. Set it false, along with
    create_gateway_subnet, if all your workstations get public IPs -- the internet gateway
    already gives those egress for free.
  EOT
}

# --- The subnet the DNS / HTTPS proxy VM runs in (on by default) -------------

variable "create_gateway_subnet" {
  type        = bool
  default     = true
  description = <<-EOT
    Reserve the subnet the DNS / HTTPS proxy VM for Ringleader's hostname-level egress control
    runs in. On by default; set false to opt out. Needs create_network.

    This creates nothing but an empty subnet and its route table, neither of which AWS bills
    for; Ringleader builds the VM itself once you declare an Edge naming this subnet
    as spec.subnet. Carving the range now means the security-group rules that permit
    workstation -> proxy traffic can name one stable range instead of one instance's address,
    and saves renumbering later.

    It is public, routed through the internet gateway, and shares the workstations subnet's
    availability zone. Both are cost decisions: internet ingress is free, so a proxy with its
    own public address carries a fleet's volume for nothing, while the same bytes through a
    managed NAT gateway meter at $0.045/GB -- and AWS charges cross-AZ traffic in both
    directions, so a misplaced proxy costs more than the instance running it.
  EOT
}

variable "gateway_subnet_cidr" {
  type        = string
  default     = null
  description = <<-EOT
    CIDR for the gateway subnet, when create_gateway_subnet is set. Unset -- the default --
    takes the 241st /24 of vpc_cidr, which is 10.60.240.0/24 on the default VPC range. It
    follows vpc_cidr wherever you move it, so a second region needs no edit here.

    It sits well clear of the workstations range so growing that subnet later does not
    collide. A /24 is deliberate headroom: one gateway serves many policies from one subnet --
    it tells them apart by source address, not by where they sit -- so this range never has to
    grow per policy; the headroom is for a second gateway, or a second region's proxy.

    Set it only to override, and then it must sit inside vpc_cidr.
  EOT

  validation {
    condition     = var.gateway_subnet_cidr == null || can(cidrhost(var.gateway_subnet_cidr, 0))
    error_message = "gateway_subnet_cidr must be a CIDR block, e.g. 10.60.240.0/24."
  }
}

# --- A subnet for the boxes a gateway GOVERNS (on by default) ----------------

variable "create_governed_subnet" {
  type        = bool
  default     = true
  description = <<-EOT
    Reserve a second subnet -- the one you put the WORKSTATIONS a gateway governs in. On by
    default; set false to opt out. Needs create_network.

    A gateway steers a whole SUBNET, and it serves only the boxes it holds a policy for, so a
    steered subnet must hold governed boxes and nothing else: put one ungoverned workstation in
    it and that box loses its egress the moment steering lands. The landing pad's
    ringleader-workstations subnet is where EVERY workstation in the VPC goes, governed or not,
    which is why the governed fleet needs a range of its own.

    It is created EMPTY and with NO route table -- deliberately, and it is the whole point.
    Ringleader claims the subnet by creating its own table and associating it, and it refuses
    a subnet that already carries one, because taking over yours would need
    ec2:ReplaceRouteTableAssociation (which the grant does not include) and nothing could put
    yours back. Until a gateway steers it, a box in here has NO route off the subnet at all:
    the VPC's main route table carries only the local route. That is the fail-safe direction --
    a governed box reaches the internet THROUGH its gateway or not at all -- but it does mean
    the gateway has to exist before the boxes do.

    AWS does not bill for a subnet, so leaving this on costs nothing until you use it.
  EOT
}

variable "governed_subnet_cidr" {
  type        = string
  default     = null
  description = <<-EOT
    CIDR for the governed subnet, when create_governed_subnet is set. Unset -- the default --
    takes the 15th /20 of vpc_cidr, which is 10.60.224.0/20 on the default VPC range, and it
    follows vpc_cidr wherever you move it.

    That sits immediately below the gateway subnet at the top of the VPC, which groups the two
    egress-control ranges together and leaves the workstations range at the bottom free to grow
    from a /20 to a /17 without colliding with either.

    It is sized like the workstations subnet rather than like the gateway one: this holds a
    FLEET, where the gateway subnet holds a VM.

    Set it only to override, and then it must sit inside vpc_cidr.
  EOT

  validation {
    condition     = var.governed_subnet_cidr == null || can(cidrhost(var.governed_subnet_cidr, 0))
    error_message = "governed_subnet_cidr must be a CIDR block, e.g. 10.60.224.0/20."
  }
}

variable "additional_governed_subnets" {
  type        = map(string)
  default     = null
  description = <<-EOT
    More governed subnets, beside the one create_governed_subnet reserves: a map of a label you
    choose to that subnet's CIDR. Needs create_network.

    A gateway steers a whole subnet, and a subnet belongs to one Ringleader namespace, so each
    namespace that runs its own gateway needs a governed subnet of its own. The label only names
    the subnet (ringleader-governed-<label>) and keys it in the additional_governed_subnet_ids
    output. It means nothing to Ringleader.

    Unset -- the default -- makes three, labelled "2", "3" and "4", for four governed subnets in
    all. They take the 9th, 10th and 11th sixteenths of vpc_cidr: 10.60.128.0/20,
    10.60.144.0/20 and 10.60.160.0/20 on the default range. A derived range that overlaps another
    subnet of this module, or any subnet already in the VPC, is left out. Nothing is derived when
    create_governed_subnet or enable_egress_control is false, or when a sixteenth of the VPC is
    smaller than AWS allows a subnet to be.

    A map you set replaces the derived one whole, and {} makes no additional subnet. So to add a
    fifth governed subnet, write out the three you have beside it, or the apply deletes them:

      additional_governed_subnets = {
        "2"    = "10.60.128.0/20"
        "3"    = "10.60.144.0/20"
        "4"    = "10.60.160.0/20"
        team-a = "10.60.176.0/20"
      }

    Each subnet is built exactly like the governed subnet above: empty, with no route table, and
    handing out no public IPs. A CIDR you write must sit inside vpc_cidr and overlap no other
    subnet, or the apply fails. If vpc_cidr comes from a resource that the same apply creates, set
    this map, because the default needs that range at plan time.

    Changing an entry's CIDR replaces its subnet, renaming a label replaces its subnet, and
    removing an entry deletes it. AWS refuses all three while an instance is still in the subnet.
  EOT

  validation {
    condition     = var.additional_governed_subnets == null ? true : alltrue([for label, cidr in var.additional_governed_subnets : can(regex("^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$", label)) && can(cidrhost(cidr, 0))])
    error_message = "additional_governed_subnets maps a label of lowercase letters, digits and hyphens (at most 40 characters, starting and ending with a letter or digit) to a CIDR block, e.g. { team-a = \"10.60.208.0/20\" }."
  }
}

# --- Flow logs for the VPC this module creates (OFF by default) -----------------------------

variable "create_flow_logs" {
  type        = bool
  default     = false
  description = <<-EOT
    Record a VPC flow log for all traffic in the VPC this module creates, accepted and rejected,
    delivered to a CloudWatch Logs group this module creates. Off by default. Needs
    create_network; a network you bring yourself is yours to log.

    It is off because it bills and grants Ringleader nothing. CloudWatch Logs charges for every
    GB of flow log records it ingests and stores, and the volume grows with the traffic your
    workstations send. It is here because compliance scans such as AWS Security Hub's EC2.6
    check expect a flow log on every VPC, and this module declares the VPC.

    The log group, the flow log and the role that delivers into the group are yours. Ringleader's
    role holds no CloudWatch Logs permission, so it can neither read nor delete them. Only the
    VPC Flow Logs service can assume the delivery role, and only for this account. The role may
    write only to this one log group.
  EOT
}

variable "flow_log_retention_days" {
  type        = number
  default     = 365
  description = <<-EOT
    How many days the flow log group keeps its records, when create_flow_logs is set. CloudWatch
    Logs accepts only the values listed in the validation below. The default keeps a year: by
    default, AWS Security Hub's CloudWatch.16 check fails a log group kept for less.
  EOT

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.flow_log_retention_days)
    error_message = "flow_log_retention_days must be one of the values CloudWatch Logs accepts: 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288 or 3653."
  }
}

variable "flow_log_group_name" {
  type        = string
  default     = "ringleader-workstations-flow-logs"
  description = <<-EOT
    Name of the CloudWatch Logs group the flow log delivers into, when create_flow_logs is set.

    A log group name is unique per account and region. Two Ringleader organizations onboarding
    into one account and region must therefore give the second a name of its own, or its apply
    fails on a group that already exists. Leave it alone on the first.
  EOT

  validation {
    condition     = can(regex("^[a-zA-Z0-9_./#-]{1,512}$", var.flow_log_group_name))
    error_message = "flow_log_group_name must be a valid CloudWatch Logs group name (1-512 chars of [a-zA-Z0-9_./#-])."
  }
}

# --- The default security group of the VPC this module creates (left alone by default) -------

variable "restrict_default_security_group" {
  type        = bool
  default     = false
  description = <<-EOT
    Remove every rule from the default security group of the VPC this module creates, and keep
    the group empty on every apply. Off by default. Needs create_network; a VPC you bring
    yourself is yours to change.

    AWS gives every VPC a default security group, which cannot be deleted. The group starts out
    allowing all outbound traffic, and all inbound traffic from anything else that carries it.
    This variable is here because compliance scans such as AWS Security Hub's EC2.2 check expect
    that group to allow no traffic, and this module declares the VPC.

    It is off because it cuts the traffic of whatever carries the group. A workstation whose
    providerConfig.aws names no security group carries it, as any EC2 instance launched without
    one does, and gets its outbound traffic from it. Before you set this, run the check in
    aws/README.md. Every workstation must name one of this module's two groups when it is
    created: security_group_id, or inbound_only_security_group_id for a workstation that declares
    spec.egress.

    Setting it also replaces the group's tags with this module's. Unsetting it later does not
    put the rules back: Terraform stops managing the group and leaves it as it is.
  EOT
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Extra tags to put on every resource this module creates."
}

variable "create_spot_service_linked_role" {
  type        = bool
  default     = false
  description = <<-EOT
    Create AWSServiceRoleForEC2Spot, the service-linked role EC2 needs in an account before it runs
    a spot instance there through the API. Off by default. Set it if you want spot workstations and
    the account does not have the role.

    An account holds at most one, and the apply fails if it is already there. The role usually exists
    if anyone has requested a spot instance in this account from the EC2 console. To check:

      aws iam get-role --role-name AWSServiceRoleForEC2Spot

    If you apply this module more than once in one account, for a second region or a second
    organization, set this in one of them only.

    The role belongs to EC2. It grants Ringleader nothing. Setting this back to false, or running
    terraform destroy, deletes the role. AWS refuses that while spot instances still use it.
    Otherwise the role is gone for everything in the account that launches spot instances.
  EOT
}
