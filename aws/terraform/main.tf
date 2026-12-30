# Ringleader AWS onboarding module (OIDC federation, keyless).
#
# Creates, in one of your AWS accounts:
#   - an IAM OIDC identity provider trusting Ringleader's per-org issuer,
#   - an IAM role Ringleader assumes via sts:AssumeRoleWithWebIdentity, whose trust
#     policy pins both the audience and the subject to your org, and whose permissions
#     policy grants only the EC2 actions the workstation lifecycle needs (plus the SSM
#     public-parameter read that resolves an AMI at launch), and
#   - optionally, a VPC + public subnet + internet gateway + security group landing pad.
#
# All on by default, and each one a variable you can set to false: the landing pad, a NAT
# gateway and private route table, the public subnet the DNS / HTTPS proxy VM for
# hostname-level egress control runs in, egress control itself (letting Ringleader manage
# the security groups that restrict where workstations may connect), and workstation IAM
# roles, which Ringleader creates for the workstations you declare one for.
#
# The defaults grant what Ringleader needs today, and some actions it does not use yet, so that using
# one later does not mean a second onboarding pass. Only the NAT gateway costs money; see
# variables.tf for what each one does and the README for how to switch any of them off.
#
# Keyless throughout: no IAM user, no access key. Revoke by removing the OIDC provider
# (or the role) and Ringleader can no longer mint into your account. This module declares
# no provider block so it can be referenced from another repository; see
# examples/standalone for a ready-to-apply root configuration.

locals {
  # The org-specific issuer Ringleader signs for you. Both pins below derive from it:
  #   iss = <issuer>       (the OIDC provider Url)
  #   sub = org:<org_uid>  (the trust policy's :sub condition)
  #   aud = <iss>/aws      (the OIDC client id and the trust policy's :aud condition)
  issuer = "${var.ringleader_issuer_url}/org/${var.org_uid}"

  # The IAM condition-key prefix is the provider Url with the scheme stripped, e.g.
  # oidc-app.ringleader.dev/org/<org-id>. AWS forms "<prefix>:aud" / "<prefix>:sub".
  oidc_condition_prefix = replace(local.issuer, "https://", "")

  audience = "${local.issuer}/aws"
  subject  = "org:${var.org_uid}"

  # A region condition is applied only when allowed_regions is non-empty.
  region_condition = length(var.allowed_regions) > 0

  # The action lists, declared once and used by both the policy below and the
  # actions_granted output. What we grant and what we tell you we granted cannot drift.
  describe_actions = [
    "ec2:DescribeInstances",
    "ec2:DescribeInstanceStatus",
    "ec2:DescribeInstanceTypes",
    "ec2:DescribeInstanceTypeOfferings",
    "ec2:DescribeImages",
    "ec2:DescribeSubnets",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeVpcs",
    "ec2:DescribeVolumes",
    "ec2:DescribeVolumesModifications",
    "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeTags",
    "ec2:DescribeAvailabilityZones",
  ]

  # The two reads that can return CONTENT rather than shape. With Attribute=userData,
  # DescribeInstanceAttribute hands back an instance's WHOLE boot payload, from outside the box,
  # with no code execution on it. It is granted so what Ringleader wrote to a box it created can be
  # read back the way an attacker would and shown to carry no bearer secret -- the check
  # Ringleader's own end-to-end suite makes against an account onboarded from this module.
  #
  # The two sit in a statement of their OWN, apart from the reads above, so that they can take the
  # same region bound as the mutating actions. The statement is on "*", so unbounded,
  # DescribeInstanceAttribute would return the user-data of every instance in the account --
  # including, where you set allowed_regions, instances in regions this role may not otherwise touch
  # at all, whose user-data is none of Ringleader's business and may hold secrets of yours. Bounded
  # with the mutating actions it reaches only instances the role already holds StopInstances +
  # ModifyInstanceAttribute + StartInstances over, which can REWRITE the bytes it merely reads, so it
  # widens nothing this grant did not already permit.
  #
  # DescribeSpotInstanceRequests finds the request behind a SPOT workstation and reports its state.
  # AWS defines a user-data field in each request it returns, so it takes the same region bound.
  user_data_read_actions = [
    "ec2:DescribeInstanceAttribute",
    "ec2:DescribeSpotInstanceRequests",
  ]

  # ModifyInstanceAttribute is what a machine RESIZE issues. EC2 refuses it on anything but a
  # stopped instance, so Ringleader stops the workstation, resizes it and starts it again; without
  # this action that cycle ends in UnauthorizedOperation and the workstation rests stopped. It sits
  # with the other mutating lifecycle actions and takes their region bound.
  #
  # The same API also sets user-data, and IAM has no condition key to tell the two apart. Ringleader
  # does not use that form: a workstation never does, and an egress gateway's user-data carries only
  # its agent bootstrap, written once at create -- its egress policy arrives over the agent's own
  # config stream, not through this API. The role already holds RunInstances, which can launch an
  # instance with any user-data at all, so the action widens nothing this grant did not permit.
  #
  # ModifyVolume grows a workstation's ROOT VOLUME without replacing the machine. EC2 can usually
  # apply it to a volume in use without stopping the instance, and it refuses to make a volume
  # smaller. The same call can also change a volume's type, IOPS, throughput and Multi-Attach
  # setting, and with them what the volume costs. RunInstances can already launch a volume of any
  # type, IOPS or throughput, and the role holds no AttachVolume, so a Multi-Attach volume cannot be
  # attached to a second instance. It takes the same region bound as the actions around it.
  #
  # Ringleader calls ModifyVolume when you raise a workstation's rootVolumeGiB, and without it EC2
  # refuses that grow. Ringleader does not call DescribeVolumesModifications yet. It is listed in
  # describe_actions above and reports a modification's state, and EC2 accepts no second change to a
  # volume until the first reaches completed. It is granted now because a landing pad is applied
  # once, in your own account, and an action added later would ask you to apply it again.
  #
  # ModifyInstanceCpuOptions turns NESTED VIRTUALIZATION on or off for an existing workstation. EC2
  # accepts it only on a stopped instance. When you change nestedVirtualization, Ringleader stops the
  # workstation, makes the change and starts it again. The same call can also change how many
  # CPU cores and threads per core are active, never above the instance type's default. EC2 charges
  # the same for the instance either way. The exception is Windows or SQL Server from a
  # license-included image, whose license can be billed per active vCPU. RunInstances can already
  # launch an instance with any of these CPU options. The role can also stop, terminate or rewrite
  # the user-data of any instance this action reaches, so ModifyInstanceCpuOptions widens nothing
  # this grant did not permit. It takes the same region bound as the actions around it.
  #
  # Without ModifyInstanceCpuOptions, EC2 refuses that change. The workstation keeps running unchanged,
  # and you have to recreate it to change nestedVirtualization.
  #
  # CancelSpotInstanceRequests ends the request behind a SPOT workstation. A persistent spot request
  # stays open after its instance is terminated, and EC2 can launch another instance for it, so
  # deleting the workstation has to cancel the request too. DescribeSpotInstanceRequests, in
  # user_data_read_actions above, finds the request and reports its state. RunInstances and CreateTags
  # already cover launching a spot instance and tagging its request.
  #
  # The cancel takes the same region bound as the actions around it and reaches every spot request
  # inside that bound, including ones Ringleader did not make. It carries no tag condition, so that
  # the permission can be checked before a launch, when there is no request yet to carry a tag.
  # Canceling a request leaves a running instance running, though nobody can stop it afterwards, and
  # EC2 terminates an instance that is already stopped. The role can already terminate any instance
  # in the same bound.
  #
  # Spot workstations need a Ringleader version that supports them on AWS. Both actions are granted
  # whatever your version, because a landing pad is applied once. A spot launch also needs a role
  # that belongs to EC2: see create_spot_service_linked_role.
  lifecycle_actions = [
    "ec2:RunInstances",
    "ec2:TerminateInstances",
    "ec2:StartInstances",
    "ec2:StopInstances",
    "ec2:ModifyInstanceAttribute",
    "ec2:ModifyVolume",
    "ec2:ModifyInstanceCpuOptions",
    "ec2:CancelSpotInstanceRequests",
    "ec2:CreateTags",
    "ec2:DeleteTags",
  ]

  # Workstation identities: these let Ringleader create the IAM role a workstation runs as, attach
  # the managed policies named for it, wrap the role in an instance profile, put that profile on
  # the instance, and delete all of it when the workstation goes. Granted only when
  # enable_workstation_identities is set, on roles and instance profiles under
  # workstation_identity_path in this account. Roles you created there by hand are within reach
  # too.
  #
  # Ringleader makes these calls when a CloudIdentity declares spec.serviceAccount.
  #
  # Nothing limits which managed policy Ringleader attaches, AdministratorAccess included, and IAM
  # has no condition key that limits the trust policy a new role is created with. So this grant
  # can reach anything in the account. That is why this onboarding asks for an AWS account
  # dedicated to Ringleader, and why a shared account should set enable_workstation_identities to
  # false. Ringleader deliberately does not get a permissions boundary or an allow-list of
  # policies. Either would cap what a namespace admin may give a workstation, and in a dedicated
  # account the account boundary already is the cap.
  #
  # AWS checks iam:PassRole on the role for AddRoleToInstanceProfile too, as a pass to EC2. The
  # PassWorkstationInstanceProfileRole statement below grants exactly that.
  workstation_identity_actions = [
    "iam:CreateRole",
    "iam:GetRole",
    "iam:DeleteRole",
    "iam:TagRole",
    "iam:UntagRole",
    "iam:ListRoleTags",
    "iam:AttachRolePolicy",
    "iam:DetachRolePolicy",
    "iam:ListAttachedRolePolicies",
    "iam:ListRolePolicies",
    "iam:ListInstanceProfilesForRole",
    "iam:CreateInstanceProfile",
    "iam:GetInstanceProfile",
    "iam:DeleteInstanceProfile",
    "iam:AddRoleToInstanceProfile",
    "iam:RemoveRoleFromInstanceProfile",
    "iam:TagInstanceProfile",
    "iam:UntagInstanceProfile",
    "iam:ListInstanceProfileTags",
  ]

  # These let Ringleader find the roles and instance profiles it made, to delete any left behind.
  # IAM does not let a policy limit these two to a path. They list every role and instance profile
  # in the account, each role with its trust policy, and never a role's permissions.
  workstation_identity_list_actions = [
    "iam:ListRoles",
    "iam:ListInstanceProfiles",
  ]

  # Putting an instance profile on an existing instance, changing it, and taking it off. Like the
  # lifecycle actions above they reach every instance and take the same region bound, and so does
  # the read that reports which profile an instance carries.
  workstation_profile_association_actions = [
    "ec2:AssociateIamInstanceProfile",
    "ec2:ReplaceIamInstanceProfileAssociation",
    "ec2:DisassociateIamInstanceProfile",
    "ec2:DescribeIamInstanceProfileAssociations",
  ]

  # Egress control: creating and maintaining the security groups that carry a workstation's
  # egress allowlist, and moving a workstation's NIC between them. Granted only when
  # enable_egress_control is set.
  #
  # The ingress pair is here for the DNS / HTTPS proxy VM, whose own group has to admit
  # workstation traffic. If you want the strict minimum for IP-level egress alone and no
  # proxy, drop those two -- the actions_granted output will show what you kept.
  # Artifact storage. The bound here is a name prefix rather than a region or a VPC, for two
  # reasons. S3 is global, so a region condition would break a bucket a customer deliberately placed
  # in another region for residency. And a bucket has no VPC. Ringleader names every bucket it
  # creates with this same prefix, so a pad that admitted a different one would match no bucket, and
  # every create would fail with a 403 that looks like a Ringleader bug. It is not a variable,
  # because the prefix is not the operator's to choose.
  #
  # `s3:ResourceAccount` is not added on top. Bucket names are global, so the prefix can match a
  # bucket in another account, and that account's bucket policy can name this role. Ringleader
  # refuses such a bucket itself. Every request it sends to these buckets, except CreateBucket and
  # ListBuckets (the s3:ListAllMyBuckets permission), names this account in the
  # x-amz-expected-bucket-owner header. S3 answers Access Denied when another account owns the
  # bucket. AWS does not offer the header on those two requests, and they need none. A create fails
  # on a name another account already holds, and a listing returns only this account's buckets. AWS
  # does not document what value the condition key has for a bucket that does not exist yet, so the
  # condition could refuse a create. On every other request, the header already makes the same
  # check.
  managed_bucket_prefix = "ringleader-"

  # Reading the bucket's own configuration is in BOTH widths. GetEncryptionConfiguration and
  # GetBucketVersioning let Ringleader report the bucket's default encryption and its versioning
  # state on the Storage object. Without them the destination still works and the status can only
  # say "unknown", which is the answer this feature exists to stop having to give.
  artifact_storage_bucket_actions = [
    "s3:ListBucket",
    "s3:GetBucketLocation",
    "s3:GetEncryptionConfiguration",
    "s3:GetBucketVersioning",
    "s3:ListBucketMultipartUploads",
  ]

  # Making and shaping a bucket is the managed width's alone. On a bucket you own, these would let
  # Ringleader delete or re-shape something of yours, which is the opposite of what that width is
  # for. PutBucketPublicAccessBlock is here because a bucket Ringleader creates is one Ringleader
  # is responsible for locking down. PutBucketVersioning turns versioning on, so S3 keeps the old
  # versions of an object, and the lifecycle actions let Ringleader set a rule under which S3
  # deletes them after a set time. The tagging actions let it tag a bucket with the Storage object
  # it was created for and read that tag back, so Ringleader can tell a bucket it created from one
  # it did not. ListBucketVersions lets it check that a bucket holds no object versions or delete
  # markers before deleting it.
  artifact_storage_manage_actions = [
    "s3:CreateBucket",
    "s3:DeleteBucket",
    "s3:GetBucketPublicAccessBlock",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutBucketVersioning",
    "s3:GetLifecycleConfiguration",
    "s3:PutLifecycleConfiguration",
    "s3:GetBucketTagging",
    "s3:PutBucketTagging",
    "s3:ListBucketVersions",
  ]

  # The object path itself. The multipart actions are not optional extras: any upload over the
  # SDK's threshold becomes a multipart upload, and a grant without them fails on a large
  # transcript and nothing else, which is the worst shape of bug to find in production.
  artifact_storage_object_actions = [
    "s3:GetObject",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:AbortMultipartUpload",
    "s3:ListMultipartUploadParts",
  ]

  # Listing the account's buckets, managed width only. A bucket's creation date is what lets
  # Ringleader tell a bucket it created from a new one with the same name that someone else created
  # after the first was deleted, and S3 reports a bucket's creation date in this listing. S3 cannot
  # bind the action to a bucket name, so it is granted on every bucket in the account, and its
  # statement names `*`. It returns each bucket's name, region and creation date, and never
  # anything inside a bucket.
  artifact_storage_list_actions = [
    "s3:ListAllMyBuckets",
  ]

  # Using a bucket's KMS key, in BOTH widths. S3 calls KMS with the caller's own permissions to read
  # or write an object encrypted with a KMS key, so without these an artifact bucket whose default
  # encryption is a key of yours refuses every read and write. GenerateDataKey encrypts a new
  # object; Decrypt reads one, lists the parts of a multipart upload and completes it.
  artifact_storage_key_actions = [
    "kms:Decrypt",
    "kms:GenerateDataKey",
  ]

  artifact_storage_managed = var.enable_artifact_storage && var.artifact_storage_bucket == ""

  # The bucket ARNs each width reaches: every `ringleader-*` bucket, or exactly the one named.
  artifact_storage_bucket_arns = local.artifact_storage_managed ? [
    "arn:${data.aws_partition.current.partition}:s3:::${local.managed_bucket_prefix}${var.artifact_storage_bucket_prefix}*",
    ] : [
    "arn:${data.aws_partition.current.partition}:s3:::${var.artifact_storage_bucket}",
  ]

  artifact_storage_object_arns = [for arn in local.artifact_storage_bucket_arns : "${arn}/*"]

  # What S3 names in the encryption context of a KMS call: the object's ARN, or the bucket's when
  # the bucket uses an S3 Bucket Key. The managed pattern ends in `*`, so it already matches both.
  artifact_storage_key_context = local.artifact_storage_managed ? local.artifact_storage_bucket_arns : concat(
    local.artifact_storage_bucket_arns,
    local.artifact_storage_object_arns,
  )

  # Creating the three objects egress control makes: one security group per compiled policy, and the
  # route table and subnet that steering uses. They get a list, and a statement, of their own
  # because the ec2:Vpc condition bounding every other write here can never match a create. AWS's
  # service reference lists what each create is authorized against -- the new object, and the VPC it
  # goes in -- and for a create it lists no ec2:Vpc key on either. A condition key missing from the
  # request makes the condition false, so under that condition all three are refused as soon as the
  # grant is bounded to a VPC. They are bounded to the same VPCs by resource ARN instead, in
  # egress_create_resources below.
  egress_create_actions = [
    "ec2:CreateSecurityGroup",
    "ec2:CreateRouteTable",
    "ec2:CreateSubnet",
  ]

  egress_group_actions = [
    "ec2:DeleteSecurityGroup",
    "ec2:AuthorizeSecurityGroupEgress",
    "ec2:RevokeSecurityGroupEgress",
    "ec2:AuthorizeSecurityGroupIngress",
    "ec2:RevokeSecurityGroupIngress",

    # Provenance for the gateway's own inbound management rule, a TCP port range from 0.0.0.0/0.
    # An operator can write that rule by hand, and one matching on all three terms is
    # indistinguishable from Ringleader's, so Ringleader stamps every range it writes with a
    # description naming the control plane behind it and can then revoke only what that stamp
    # proves is its own.
    #
    # The stamp on a NEW rule needs no grant: it rides the AuthorizeSecurityGroupIngress above.
    # This action is for a rule that already exists WITHOUT one. An authorize naming an existing
    # protocol, port range and source is rejected as a duplicate, and the description is not part
    # of what EC2 compares, so an authorize can never back-fill one. This action can, and it is
    # the narrowest thing that can: it selects a rule by that same tuple and replaces its
    # description text, expressing no protocol, port or address of its own, so it cannot add,
    # remove or widen a rule. (ec2:ModifySecurityGroupRules would also write a description -- and
    # would also be able to REWRITE the rule, which is why it is not granted here.)
    #
    # It acts on the security group itself, exactly as the pair above does, so this statement's
    # ec2:Vpc and region bounds already cover it and it needs no statement of its own.
    #
    # Ringleader already writes the stamp on every new rule. The back-fill onto an old rule ships
    # later, and this grant deliberately arrives ahead of it. A landing
    # pad is applied ONCE, in your own account, by you, so an action added afterwards costs a
    # second apply.
    "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
  ]

  # Steering: what makes a workstation's traffic ARRIVE at the DNS / HTTPS proxy when a policy
  # names hostnames rather than address ranges. On AWS a route table is per SUBNET, so steering
  # is per subnet rather than per workstation -- which is why subnet and route-table writes are
  # here and are not in the base grant. It is NOT a subnet per policy: the gateway tells
  # policies apart by SOURCE ADDRESS, so one subnet and one route table serve a whole governed
  # fleet on many different policies. What per-subnet steering does force is placement, which is
  # what create_governed_subnet below exists to give you.
  #
  # ec2:ModifyNetworkInterfaceAttribute (granted separately below) does double duty: it moves a
  # running workstation between security groups, and it clears the source/destination check on
  # the proxy's own interface, without which AWS silently drops every packet it forwards.
  # CreateRouteTable and CreateSubnet belong to this set too, and are in egress_create_actions above
  # for the reason given there.
  egress_route_actions = [
    "ec2:DeleteRouteTable",
    "ec2:CreateRoute",
    "ec2:ReplaceRoute",
    "ec2:DeleteRoute",
    "ec2:AssociateRouteTable",
    "ec2:DisassociateRouteTable",
    "ec2:DeleteSubnet",
  ]

  # For the gateway's own reserved address. In a list of its own for the same reason the others are:
  # the actions_granted output is built from these lists, and an action declared only inside the
  # statement below is an action that output silently understates.
  egress_address_actions = [
    "ec2:AllocateAddress",
    "ec2:ReleaseAddress",
    "ec2:AssociateAddress",
    "ec2:DisassociateAddress",
    "ec2:DescribeAddresses",
  ]

  # The two reads the reconciler and its sweep need, in their own list because they cannot go
  # in the statement above. Neither supports resource-level permissions, so `ec2:Vpc` is simply
  # absent from the request context and a condition on it can never match: granting them there reads
  # correctly and denies at runtime. AWS documents this in as many words -- "the Describe actions do
  # not support resource-level permissions, so you must specify them in a separate statement without
  # conditions". The region condition is fine (`aws:RequestedRegion` is global and present on every
  # request); only the VPC one is not.
  egress_describe_actions = [
    "ec2:DescribeSecurityGroupRules",
    "ec2:DescribeRouteTables",
  ]

  # The VPCs the egress permissions are bounded to. When this module created the network we
  # use that VPC; otherwise you name your own in egress_vpc_ids. Empty means the permissions
  # are bounded only by allowed_regions, if set -- see the variable's description.
  egress_vpc_ids = length(var.egress_vpc_ids) > 0 ? var.egress_vpc_ids : (
    var.create_network ? [aws_vpc.workstations[0].id] : []
  )

  # ec2:Vpc takes a VPC ARN. The region is left as a wildcard (matched with StringLike) so
  # this works whatever region the VPC is in without a second data source; the account is
  # pinned, and allowed_regions still bounds the region separately.
  egress_vpc_arns = [
    for id in local.egress_vpc_ids :
    "arn:${data.aws_partition.current.partition}:ec2:*:${data.aws_caller_identity.current.account_id}:vpc/${id}"
  ]

  # What the creates may name: the VPCs above, plus a new object of each kind they make, in this
  # account. AWS's service reference lists the VPC among the resources each create is authorized
  # against, so listing only your VPCs here keeps each new group, route table and subnet inside
  # them. AWS's own example policies do not show a create scoped this way, so that bound rests on
  # the service reference alone. With no VPC known this is "*", and the region bound is all there
  # is, exactly as for the other writes.
  egress_create_resources = length(local.egress_vpc_arns) > 0 ? concat(local.egress_vpc_arns, [
    for kind in ["security-group", "route-table", "subnet"] :
    "arn:${data.aws_partition.current.partition}:ec2:*:${data.aws_caller_identity.current.account_id}:${kind}/*"
  ]) : ["*"]

  # The secondary SSH port (see the security group below). Fixed by Ringleader, so it is a
  # constant here rather than a variable: you never have to know the number, and it cannot
  # drift from the port Ringleader actually dials. A wrong value would be an ingress rule
  # that exists, reads correctly in the console, and admits nothing.
  secondary_ssh_port = 2222

  # Unset mirrors ssh_source_ranges: if you opened 22 to your engineers you almost certainly
  # want 2222 open to the same people. An explicit [] creates no rule for it.
  secondary_ssh_ranges = var.secondary_ssh_source_ranges == null ? var.ssh_source_ranges : var.secondary_ssh_source_ranges

  # The inbound rules BOTH workstation security groups carry, written once. The two groups below
  # are deliberately identical on ingress and differ only in egress, and a second copy of this
  # list is exactly how they would stop being identical -- leaving a workstation you can reach
  # or one you cannot, depending on which id you handed back.
  workstation_ingress = concat(
    length(var.ssh_source_ranges) > 0 ? [{
      description = "SSH from the ranges your engineers connect from."
      port        = 22
      cidr_blocks = var.ssh_source_ranges
    }] : [],
    length(local.secondary_ssh_ranges) > 0 ? [{
      description = "Secondary SSH port, for workstation types that run their own SSH daemon."
      port        = local.secondary_ssh_port
      cidr_blocks = local.secondary_ssh_ranges
    }] : [],
  )
}

# 1. The federation trust: an IAM OIDC identity provider for Ringleader's per-org issuer.
#
# The thumbprint is read from the issuer's live TLS chain -- the last certificate the server
# presents, which is the top-most CA in that chain. AWS no longer verifies it for an IdP
# served from a well-known public CA (Ringleader's issuer is), but the API still requires the
# field, so we compute it rather than hardcode a value that rots.
data "tls_certificate" "issuer" {
  url = var.ringleader_issuer_url
}

# The partition every ARN below is built in, read from the caller rather than assumed: `aws`
# in commercial regions, `aws-us-gov` in GovCloud, `aws-cn` in China. A hardcoded "aws"
# produces policies that are syntactically valid and match nothing outside the commercial
# partition -- an AccessDenied at box-create that points nowhere near its cause.
data "aws_partition" "current" {}

data "aws_caller_identity" "current" {}

resource "aws_iam_openid_connect_provider" "ringleader" {
  url             = local.issuer
  client_id_list  = [local.audience]
  thumbprint_list = [data.tls_certificate.issuer.certificates[length(data.tls_certificate.issuer.certificates) - 1].sha1_fingerprint]

  tags = merge(var.tags, { "ringleader.dev/managed" = "onboarding" })
}

# 2. The role Ringleader assumes. Its trust policy admits only an AssumeRoleWithWebIdentity
#    call presenting a Ringleader-signed assertion whose aud and sub match your org -- a
#    token minted for any other Ringleader customer carries a different subject and is
#    refused here.
#
# The `sub` condition is the whole security property, so it is worth understanding before
# editing. Every Ringleader customer's assertion is signed by the same issuer service; what
# distinguishes your org from every other one is the `sub` claim, and the only thing that
# makes AWS check it is the StringEquals condition below.
#
# A trust policy that drops that condition -- or matches it with StringLike and a wildcard --
# will accept another Ringleader customer's assertion and hand them credentials in your
# account. Use StringEquals on a literal subject, always. To admit a second org, apply the
# module again rather than generalising the match. This is spelled out because the industry
# copy-paste for web-identity trust policies is exactly the wildcard form.
data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "RingleaderOrgFederation"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.ringleader.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_condition_prefix}:aud"
      values   = [local.audience]
    }

    condition {
      test     = "StringEquals"
      variable = "${local.oidc_condition_prefix}:sub"
      values   = [local.subject]
    }
  }
}

resource "aws_iam_role" "ringleader" {
  name                 = var.role_name
  description          = "Least-privilege role Ringleader federates into (AssumeRoleWithWebIdentity) to manage workstation EC2 instances."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = var.permissions_boundary_arn
  max_session_duration = var.max_session_duration

  tags = merge(var.tags, { "ringleader.dev/managed" = "onboarding" })
}

# 3. The permissions policy: the EC2 actions the workstation lifecycle drives, and nothing
#    account-broad. The Describe* actions are on "*", and all but DescribeInstanceAttribute
#    support no narrower resource; the mutating actions are on "*" too (RunInstances touches many
#    resource types) but are optionally bounded to allowed_regions -- and so are the TWO reads
#    that can return an instance's user-data, which is why they are a statement of their own. The
#    SSM read is the public-parameter AMI resolve (spec.image.distribution/version maps to a
#    resolve:ssm:/aws/service/... alias).
#
# Scoped by region rather than by resource tag, deliberately. Tag-scoping RunInstances
# correctly requires conditions across every resource type a launch touches -- instance,
# volume, network-interface, security-group, subnet, image -- plus a matching
# ec2:CreateAction condition on CreateTags. It is easy to get subtly wrong, and the failure
# is an opaque UnauthorizedOperation at box-create that looks like a Ringleader bug. A region
# bound is simple, readable in the console, and already confines the role to where you run
# workstations. Tighten further if your platform team wants to; this is the floor, not a
# ceiling.
data "aws_iam_policy_document" "permissions" {
  statement {
    sid       = "Ec2Describe"
    effect    = "Allow"
    actions   = local.describe_actions
    resources = ["*"]
  }

  # The user-data reads, in a statement of their own to carry the region bound the reads above
  # deliberately do not -- see user_data_read_actions.
  statement {
    sid       = "Ec2DescribeUserData"
    effect    = "Allow"
    actions   = local.user_data_read_actions
    resources = ["*"]

    dynamic "condition" {
      for_each = local.region_condition ? [1] : []
      content {
        test     = "StringEquals"
        variable = "aws:RequestedRegion"
        values   = var.allowed_regions
      }
    }
  }

  statement {
    sid       = "Ec2Lifecycle"
    effect    = "Allow"
    actions   = local.lifecycle_actions
    resources = ["*"]

    dynamic "condition" {
      for_each = local.region_condition ? [1] : []
      content {
        test     = "StringEquals"
        variable = "aws:RequestedRegion"
        values   = var.allowed_regions
      }
    }
  }

  statement {
    sid    = "SsmPublicParameterRead"
    effect = "Allow"
    actions = [
      "ssm:GetParameters",
      "ssm:GetParameter",
    ]
    # The AWS-owned public AMI parameters the alias table resolves
    # (/aws/service/canonical/..., /aws/service/debian/..., /aws/service/ami-amazon-linux-latest/...).
    resources = ["arn:${data.aws_partition.current.partition}:ssm:*::parameter/aws/service/*"]
  }

  # Pass an instance-profile role to a workstation (runtime identities). On by default, and
  # scoped to roles under workstation_identity_path.
  dynamic "statement" {
    for_each = var.enable_workstation_identities ? [1] : []
    content {
      sid       = "PassWorkstationInstanceProfileRole"
      effect    = "Allow"
      actions   = ["iam:PassRole"]
      resources = ["arn:${data.aws_partition.current.partition}:iam::*:role${var.workstation_identity_path}*"]
      condition {
        test     = "StringEquals"
        variable = "iam:PassedToService"
        values   = ["ec2.amazonaws.com"]
      }
    }
  }

  # Create, change and delete the roles and instance profiles workstations run as. See
  # workstation_identity_actions for what this can reach.
  dynamic "statement" {
    for_each = var.enable_workstation_identities ? [1] : []
    content {
      sid     = "ManageWorkstationIdentities"
      effect  = "Allow"
      actions = local.workstation_identity_actions
      resources = [
        "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role${var.workstation_identity_path}*",
        "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:instance-profile${var.workstation_identity_path}*",
      ]
    }
  }

  dynamic "statement" {
    for_each = var.enable_workstation_identities ? [1] : []
    content {
      sid       = "ListWorkstationIdentities"
      effect    = "Allow"
      actions   = local.workstation_identity_list_actions
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = var.enable_workstation_identities ? [1] : []
    content {
      sid       = "AssociateWorkstationInstanceProfile"
      effect    = "Allow"
      actions   = local.workstation_profile_association_actions
      resources = ["*"]

      dynamic "condition" {
        for_each = local.region_condition ? [1] : []
        content {
          test     = "StringEquals"
          variable = "aws:RequestedRegion"
          values   = var.allowed_regions
        }
      }
    }
  }

  # Egress control. Ringleader compiles each distinct egress policy into one
  # security group and attaches it to the workstations that carry that policy, so a fleet
  # sharing a policy costs one group rather than one per instance -- which matters, because
  # AWS caps an ENI at 5 security groups and a region at 2,500 groups.
  #
  # Bounded to the VPCs in egress_vpc_ids where one is known (see that variable), so these
  # permissions cannot touch a security group elsewhere in the account. The region condition
  # applies as well when allowed_regions is set, and with no VPC known it is the only bound; the
  # module says so at apply time.
  dynamic "statement" {
    for_each = var.enable_egress_control ? [1] : []
    content {
      sid       = "EgressSecurityGroups"
      effect    = "Allow"
      actions   = concat(local.egress_group_actions, local.egress_route_actions)
      resources = ["*"]

      dynamic "condition" {
        for_each = local.region_condition ? [1] : []
        content {
          test     = "StringEquals"
          variable = "aws:RequestedRegion"
          values   = var.allowed_regions
        }
      }

      dynamic "condition" {
        for_each = length(local.egress_vpc_arns) > 0 ? [1] : []
        content {
          test     = "StringLike"
          variable = "ec2:Vpc"
          values   = local.egress_vpc_arns
        }
      }
    }
  }

  # The creates, bounded by resource ARN rather than by the ec2:Vpc condition above, which no create
  # can satisfy. egress_create_actions says why, and egress_create_resources describes the bound.
  dynamic "statement" {
    for_each = var.enable_egress_control ? [1] : []
    content {
      sid       = "EgressCreate"
      effect    = "Allow"
      actions   = local.egress_create_actions
      resources = local.egress_create_resources

      dynamic "condition" {
        for_each = local.region_condition ? [1] : []
        content {
          test     = "StringEquals"
          variable = "aws:RequestedRegion"
          values   = var.allowed_regions
        }
      }
    }
  }

  # The reads, deliberately unbounded by VPC -- see egress_describe_actions above. They are
  # still gated on enable_egress_control and still bounded by region, so they widen nothing a
  # customer did not ask for; the base grant's own Describe statement is left untouched.
  dynamic "statement" {
    for_each = var.enable_egress_control ? [1] : []
    content {
      sid       = "EgressDescribe"
      effect    = "Allow"
      actions   = local.egress_describe_actions
      resources = ["*"]

      dynamic "condition" {
        for_each = local.region_condition ? [1] : []
        content {
          test     = "StringEquals"
          variable = "aws:RequestedRegion"
          values   = var.allowed_regions
        }
      }
    }
  }

  # A reserved address for the egress gateway. Ringleader does not use these actions yet: the gateway
  # leaves on the subnet's auto-assigned address, which changes when Ringleader replaces that machine,
  # so an upstream that allowlists the address has to be updated. They are granted now so that
  # reserving one later does not ask you to apply this again.
  #
  # Bounded by REGION and not by VPC: an Elastic IP is an account-level resource and is not
  # associated with a VPC at allocation time, so an ec2:Vpc condition on AllocateAddress can never
  # match -- the same reason the reads above carry none.
  dynamic "statement" {
    for_each = var.enable_egress_control ? [1] : []
    content {
      sid       = "EgressGatewayAddress"
      effect    = "Allow"
      actions   = local.egress_address_actions
      resources = ["*"]

      dynamic "condition" {
        for_each = local.region_condition ? [1] : []
        content {
          test     = "StringEquals"
          variable = "aws:RequestedRegion"
          values   = var.allowed_regions
        }
      }
    }
  }

  # The other half of egress control: moving a workstation's NIC onto the security group its
  # policy compiled to. This is what makes a policy change take effect on a running
  # workstation rather than only on the next one created.
  #
  # ModifyNetworkInterfaceAttribute authorizes against both the interface and the groups
  # being set, so the ec2:Vpc condition bounds it to your workstations VPC on both counts.
  dynamic "statement" {
    for_each = var.enable_egress_control ? [1] : []
    content {
      sid       = "EgressAttachToInstances"
      effect    = "Allow"
      actions   = ["ec2:ModifyNetworkInterfaceAttribute"]
      resources = ["*"]

      dynamic "condition" {
        for_each = local.region_condition ? [1] : []
        content {
          test     = "StringEquals"
          variable = "aws:RequestedRegion"
          values   = var.allowed_regions
        }
      }

      dynamic "condition" {
        for_each = length(local.egress_vpc_arns) > 0 ? [1] : []
        content {
          test     = "StringLike"
          variable = "ec2:Vpc"
          values   = local.egress_vpc_arns
        }
      }
    }
  }

  # Artifact storage: where a namespace's payload bytes live (enable_artifact_storage).
  #
  # It grants no bucket and declares none. Which bucket a Ringleader namespace writes to is
  # declared on a Storage object over there, and until one exists nothing is written here.
  #
  # Two statements because S3 splits its authorization that way: bucket-level actions authorize
  # against the BUCKET arn and object-level ones against `<bucket>/*`, and a policy that puts
  # `s3:ListBucket` on the object arn is the classic S3 mistake -- it lints clean, deploys, and
  # denies at runtime.
  dynamic "statement" {
    for_each = var.enable_artifact_storage ? [1] : []
    content {
      sid       = "ArtifactStorageBuckets"
      effect    = "Allow"
      actions   = local.artifact_storage_bucket_actions
      resources = local.artifact_storage_bucket_arns
    }
  }

  # Making and shaping a bucket is the MANAGED width's alone, and it is a statement of its own so
  # that the two widths differ by whether a statement is present rather than by what is inside
  # one. That is what lets the CloudFormation route say the same thing in a template language
  # with no list arithmetic, and what the route-parity guard compares.
  dynamic "statement" {
    for_each = local.artifact_storage_managed ? [1] : []
    content {
      sid       = "ArtifactStorageBucketProvisioning"
      effect    = "Allow"
      actions   = local.artifact_storage_manage_actions
      resources = local.artifact_storage_bucket_arns
    }
  }

  dynamic "statement" {
    for_each = var.enable_artifact_storage ? [1] : []
    content {
      sid       = "ArtifactStorageObjects"
      effect    = "Allow"
      actions   = local.artifact_storage_object_actions
      resources = local.artifact_storage_object_arns
    }
  }

  # A statement of its own because the listing cannot name a bucket, and an action with no
  # resource type placed beside a bucket ARN is refused on every call.
  dynamic "statement" {
    for_each = local.artifact_storage_managed ? [1] : []
    content {
      sid       = "ArtifactStorageBucketListing"
      effect    = "Allow"
      actions   = local.artifact_storage_list_actions
      resources = ["*"]
    }
  }

  # KMS keys in this account, used only through S3 and only for the artifact buckets above. Both
  # conditions are needed. Without kms:ViaService the role could call KMS directly. Without the
  # encryption context it could use a key through S3 for a bucket the statements above do not
  # cover. A key in another account is not covered: IAM needs both that key's policy and a policy
  # on this role to allow it, and this statement names only keys in this account.
  dynamic "statement" {
    for_each = var.enable_artifact_storage ? [1] : []
    content {
      sid       = "ArtifactStorageKeys"
      effect    = "Allow"
      actions   = local.artifact_storage_key_actions
      resources = ["arn:${data.aws_partition.current.partition}:kms:*:${data.aws_caller_identity.current.account_id}:key/*"]

      condition {
        test     = "StringLike"
        variable = "kms:ViaService"
        values   = ["s3.*.amazonaws.com"]
      }

      condition {
        test     = "StringLike"
        variable = "kms:EncryptionContext:aws:s3:arn"
        values   = local.artifact_storage_key_context
      }
    }
  }
}

resource "aws_iam_role_policy" "ringleader" {
  name   = "ringleader-workstations"
  role   = aws_iam_role.ringleader.id
  policy = data.aws_iam_policy_document.permissions.json
}

# EC2's own service-linked role for spot instances, AWSServiceRoleForEC2Spot. EC2 assumes it, and
# Ringleader cannot. AWS sets its trust and its permissions.
#
# Off by default, because an account holds at most one and the create fails where it exists.
# Ringleader's role is not given iam:CreateServiceLinkedRole, so creating it stays your decision.
resource "aws_iam_service_linked_role" "spot" {
  count            = var.create_spot_service_linked_role ? 1 : 0
  aws_service_name = "spot.amazonaws.com"
  tags             = var.tags
}

# --- Optional network landing pad (public subnet; egress + optional inbound SSH) -----------
#
# One region's worth. An AWS VPC is regional, so a second region means a second VPC and,
# eventually, an inter-region Transit Gateway to join them -- which cannot route overlapping
# ranges. Two regions applied on one range can never be peered, and the only remedy is to
# renumber and re-onboard, so the allocation has to be right from the FIRST apply.
#
# Hence the ranges are DERIVED rather than documented. region_indexes maps each region to the
# /16 its landing pad takes, and the module reads the index for the region it is actually
# applying in -- so two regions given one map cannot take one range whatever order they are
# applied in. Every subnet then comes out of that /16, so there is no second variable to keep
# in step and no way to move the VPC and leave a subnet behind.
#
# Every default below reproduces the literal this module shipped before the derivation, so an
# existing single-region landing pad plans as a no-op: see aws/README.md for the table.

data "aws_availability_zones" "available" {
  count = var.create_network ? 1 : 0
  state = "available"
}

# The region the CALLER configured on its provider. This module declares no provider block, so
# this is the only way it can learn where it is being applied -- which is what binds an index
# in region_indexes to a region rather than to whichever tfvars file was reached for.
data "aws_region" "current" {
  # Checked here because this data source is read on every apply. Flow logs and the default
  # security group both belong to the VPC this module creates. Without that VPC either switch
  # would plan nothing. A customer who set one for a compliance scan would believe it had taken
  # effect.
  lifecycle {
    precondition {
      condition     = var.create_network || !var.create_flow_logs
      error_message = "create_flow_logs is set, but create_network is false, so this module creates no VPC to record flow logs for. Turn on flow logs for your own VPC where it is declared, or unset create_flow_logs."
    }

    precondition {
      condition     = var.create_network || !var.restrict_default_security_group
      error_message = "restrict_default_security_group is set, but create_network is false, so this module creates no VPC whose default security group it could empty. Empty the default security group of your own VPC where that VPC is declared, or unset restrict_default_security_group."
    }
  }
}

locals {
  # Read ONCE, deliberately: three call sites reading it separately would be three deprecation
  # surfaces to chase the next time this attribute is renamed. `region` is the v6 spelling; `name`
  # and `id` are both deprecated there, which is why versions.tf floors the provider at >= 6.0.
  region = data.aws_region.current.region

  # An unlisted region falls back to index 0 so the expressions below stay evaluable; the
  # precondition on the VPC is what actually refuses it, with a message that names the region.
  region_index = try(var.region_indexes[local.region], 0)

  region_index_known = contains(keys(var.region_indexes), local.region)

  # 10.(60 + index).0.0/16. Index 0 is 10.60.0.0/16, this module's historical default.
  vpc_cidr = var.vpc_cidr != null ? var.vpc_cidr : cidrsubnet("10.0.0.0/8", 8, 60 + local.region_index)

  # The three subnets, carved out of whichever /16 the VPC took. The offsets reproduce the
  # literals these variables used to default to: the first /20, the 15th /20 immediately below
  # the gateway range, and the 241st /24 at the top.
  subnet_cidr          = var.subnet_cidr != null ? var.subnet_cidr : cidrsubnet(local.vpc_cidr, 4, 0)
  governed_subnet_cidr = var.governed_subnet_cidr != null ? var.governed_subnet_cidr : cidrsubnet(local.vpc_cidr, 4, 14)
  gateway_subnet_cidr  = var.gateway_subnet_cidr != null ? var.gateway_subnet_cidr : cidrsubnet(local.vpc_cidr, 8, 240)
}

# --- The additional governed subnets the module makes when you name none ----------------------
#
# additional_governed_subnets left null derives the three below. Any map you set wins as it is, {}
# included. A label's range depends on the VPC's range alone, never on which other labels fit, so a
# change elsewhere cannot move a subnet that exists.
#
# A derived range is dropped, not moved, when it overlaps a range already in use: another subnet of
# this module, or a subnet that you or anything else put in this VPC. Without that, an apply on a
# network carved by hand would fail at the cloud API. The lookups read the live VPC by name,
# because a new VPC's id is unknown at plan time and for_each cannot wait for it. They find nothing
# before the VPC exists, and they run only when the ranges are derived.

locals {
  # Label => which sixteenth of the VPC it takes: the 9th, 10th and 11th, which are /20s on a /16.
  # They sit above the lower half, which stays free for the workstations subnet to grow into.
  default_governed_blocks = { "2" = 8, "3" = 9, "4" = 10 }

  derive_governed_subnets = var.additional_governed_subnets == null && var.create_network && var.create_governed_subnet && var.enable_egress_control

  # AWS accepts no subnet smaller than a /28, so a VPC smaller than a /24 derives none.
  derived_governed_subnets = {
    for label, block in local.default_governed_blocks : label => cidrsubnet(local.vpc_cidr, 4, block)
    if local.derive_governed_subnets && try(tonumber(split("/", local.vpc_cidr)[1]) <= 24, false)
  }
}

data "aws_vpcs" "existing" {
  count = local.derive_governed_subnets ? 1 : 0

  filter {
    name   = "tag:Name"
    values = ["ringleader-workstations"]
  }

  filter {
    name   = "cidr-block"
    values = [local.vpc_cidr]
  }
}

data "aws_subnets" "existing" {
  count = length(flatten(data.aws_vpcs.existing[*].ids)) > 0 ? 1 : 0

  filter {
    name   = "vpc-id"
    values = data.aws_vpcs.existing[0].ids
  }
}

data "aws_subnet" "existing" {
  for_each = toset(flatten(data.aws_subnets.existing[*].ids))
  id       = each.value
}

locals {
  # The subnets the derivation made on an earlier apply are in the VPC too, and are not in the way.
  # They are the ones at exactly a derived range that carry that label's name, or no name at all: a
  # provider with ignore_tags can hide the Name. A subnet there with a different name is not ours.
  taken_subnet_ranges = [
    for cidr in concat(
      [local.subnet_cidr, local.governed_subnet_cidr, local.gateway_subnet_cidr],
      [
        for subnet in data.aws_subnet.existing : subnet.cidr_block
        if !contains(
          flatten([for label, cidr in local.derived_governed_subnets : ["ringleader-governed-${label} ${cidr}", " ${cidr}"]]),
          "${try(subnet.tags["Name"], "")} ${subnet.cidr_block}",
        )
      ],
    ) : cidr if can(regex("^[0-9.]+/[0-9]+$", cidr))
  ]

  # Every range as its first address and its size, which is what the overlap test below needs.
  governed_ranges = {
    for cidr in distinct(concat(values(local.derived_governed_subnets), local.taken_subnet_ranges)) : cidr => {
      first = sum([for i, octet in split(".", cidrhost(cidr, 0)) : tonumber(octet) * pow(256, 3 - i)])
      size  = pow(2, 32 - tonumber(split("/", cidr)[1]))
    }
  }

  additional_governed_subnets = var.additional_governed_subnets != null ? var.additional_governed_subnets : tomap({
    for label, cidr in local.derived_governed_subnets : label => cidr
    if alltrue([
      for taken in local.taken_subnet_ranges :
      local.governed_ranges[cidr].first >= local.governed_ranges[taken].first + local.governed_ranges[taken].size ||
      local.governed_ranges[taken].first >= local.governed_ranges[cidr].first + local.governed_ranges[cidr].size
    ])
  })
}

resource "aws_vpc" "workstations" {
  count                = var.create_network ? 1 : 0
  cidr_block           = local.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(var.tags, { Name = "ringleader-workstations" })

  # The allocation has to be DECLARED, because Terraform cannot discover it. There is no signal
  # in a fresh state that says "this is the second region", so a module that accepted silence
  # would hand the second apply the first one's range and only find out at the peering months
  # later, when renumbering means re-onboarding. Refusing silence is what makes the collision
  # impossible instead of merely discouraged -- and the right moment to insist is the FIRST
  # apply, which is the only one where the answer is still free.
  #
  # Both preconditions are skipped entirely when create_network is false: a customer who brings
  # their own network never carves a range here and has nothing to declare.
  lifecycle {
    precondition {
      condition     = length(var.region_indexes) > 0 || var.vpc_cidr != null
      error_message = "region_indexes is empty, so this landing pad cannot know whether ${local.region} is your first region or your second. Name every region you onboard -- region_indexes = { \"${local.region}\" = 0 } keeps this one on 10.60.0.0/16, the range it has always had -- and give the next region index 1. Or set vpc_cidr to allocate the ranges yourself."
    }

    precondition {
      condition     = local.region_index_known || var.vpc_cidr != null
      error_message = "region_indexes does not name ${local.region}, the region this provider is configured for, so this apply would take index 0's range a second time. Add \"${local.region}\" with an index no other region uses, or set vpc_cidr to allocate this region's range yourself."
    }
  }
}

resource "aws_internet_gateway" "workstations" {
  count  = var.create_network ? 1 : 0
  vpc_id = aws_vpc.workstations[0].id
  tags   = merge(var.tags, { Name = "ringleader-workstations" })
}

resource "aws_subnet" "workstations" {
  count                   = var.create_network ? 1 : 0
  vpc_id                  = aws_vpc.workstations[0].id
  cidr_block              = local.subnet_cidr
  availability_zone       = coalesce(var.availability_zone, data.aws_availability_zones.available[0].names[0])
  map_public_ip_on_launch = true
  tags                    = merge(var.tags, { Name = "ringleader-workstations" })
}

resource "aws_route_table" "workstations" {
  count  = var.create_network ? 1 : 0
  vpc_id = aws_vpc.workstations[0].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.workstations[0].id
  }

  tags = merge(var.tags, { Name = "ringleader-workstations" })
}

resource "aws_route_table_association" "workstations" {
  count          = var.create_network ? 1 : 0
  subnet_id      = aws_subnet.workstations[0].id
  route_table_id = aws_route_table.workstations[0].id
}

# Inbound SSH -- the difference between a workstation that comes up and one you can use.
# Egress is open (a workstation needs it to come up); ingress is 22 from ssh_source_ranges,
# plus the opt-in secondary port, and nothing at all while both lists are empty. Ringleader
# attaches a group of its own beside this one, admitting 22 and 2222 from any address, so an
# empty list here does not leave its workstations closed.
#
# This is the group for a workstation that declares NO egress policy, and the only one until
# egress control shipped. A workstation that declares one wants the inbound-only group below
# instead; the comment there is the whole reason there are two.
resource "aws_security_group" "workstations" {
  count = var.create_network ? 1 : 0
  name  = "ringleader-workstations"
  # Don't restate the ingress list here as it grows: `description` is ForceNew, so editing it
  # replaces the group and changes the id you handed back to Ringleader
  # (providerConfig.aws.securityGroupIds). The rules below are the authority on what is open.
  description = "Ringleader workstations: egress out; inbound SSH only from ssh_source_ranges."
  vpc_id      = aws_vpc.workstations[0].id

  egress {
    description = "All egress (a workstation reaching the Ringleader control plane)."
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # 22 from ssh_source_ranges, plus a second SSH port opened to the same ranges unless you say
  # otherwise. Some Ringleader workstation types run their own SSH daemon on that second port
  # inside the instance, while the instance's own sshd keeps 22, and `rl shell` dials it for
  # such a workstation. Others never use it, and for those the rule is harmless -- which is why
  # it follows ssh_source_ranges rather than making you find out which kind you are running.
  # Set secondary_ssh_source_ranges = [] to close it.
  # Assigned rather than written as `dynamic "ingress"` blocks, and that is load-bearing. The
  # provider reads ingress in attributes-as-blocks mode, where a configuration carrying NO block
  # means "Terraform does not manage ingress" rather than "there is no ingress" -- so a dynamic
  # block that produces nothing leaves whatever a previous apply opened in place, and clearing
  # ssh_source_ranges would silently keep the port open. An assignment always states the whole
  # list, including the empty one, so an empty list closes the group. Ringleader adds its own
  # rules in a group of its own, never in this one, so being authoritative here takes nothing
  # from it.
  ingress = [for r in local.workstation_ingress : {
    description      = r.description
    from_port        = r.port
    to_port          = r.port
    protocol         = "tcp"
    cidr_blocks      = r.cidr_blocks
    ipv6_cidr_blocks = []
    prefix_list_ids  = []
    security_groups  = []
    self             = false
  }]

  tags = merge(var.tags, { Name = "ringleader-workstations" })
}

# The same group for a workstation that DECLARES AN EGRESS POLICY: identical inbound rules, and
# no egress rule whatsoever.
#
# # Why a second group rather than an edit to the one above
#
# A security group is ALLOW-ONLY -- it cannot express a deny -- and EC2 AGGREGATES the rules of
# every group attached to a network interface. So the group Ringleader compiles a policy into
# can only ever ADD to what the box's other groups already permit. Beside the landing pad above
# it adds to `0.0.0.0/0` and narrows nothing at all; beside this one it IS the union, which is
# what makes the policy the box's actual limit.
#
# Both groups have to exist. Take the egress rule off the landing pad and every workstation
# WITHOUT a policy loses the egress it needs to come up at all.
#
# # An empty egress rule set is the mechanism, not an oversight
#
# AWS gives every new security group an allow-all egress rule; Terraform is authoritative over
# the rules it declares and removes the ones it does not, so declaring no `egress` block leaves
# this group with zero egress rules -- and a security group with no egress rules permits no
# egress. Adding an egress rule here to "fix" it re-breaks every policy-bearing workstation in
# the VPC. (The CloudFormation path cannot express this: see aws/cloudformation/.)
#
# Ringleader REFUSES to launch a policy-bearing workstation whose other security groups permit
# egress, naming the offending group, rather than report a policy it cannot deliver. So handing
# back the wrong id is a workstation that does not start -- loud, and the reason the two ids are
# labelled separately in outputs.tf.
resource "aws_security_group" "workstations_inbound_only" {
  count = var.create_network && var.enable_egress_control ? 1 : 0
  name  = "ringleader-workstations-inbound-only"
  # `description` is ForceNew here too -- see the group above.
  description = "Ringleader workstations with a declared egress policy: inbound SSH only, no egress."
  vpc_id      = aws_vpc.workstations[0].id

  # Deliberately no `egress` block. See above.

  # Assigned rather than written as `dynamic "ingress"` blocks, and that is load-bearing. The
  # provider reads ingress in attributes-as-blocks mode, where a configuration carrying NO block
  # means "Terraform does not manage ingress" rather than "there is no ingress" -- so a dynamic
  # block that produces nothing leaves whatever a previous apply opened in place, and clearing
  # ssh_source_ranges would silently keep the port open. An assignment always states the whole
  # list, including the empty one, so an empty list closes the group. Ringleader adds its own
  # rules in a group of its own, never in this one, so being authoritative here takes nothing
  # from it.
  ingress = [for r in local.workstation_ingress : {
    description      = r.description
    from_port        = r.port
    to_port          = r.port
    protocol         = "tcp"
    cidr_blocks      = r.cidr_blocks
    ipv6_cidr_blocks = []
    prefix_list_ids  = []
    security_groups  = []
    self             = false
  }]

  tags = merge(var.tags, { Name = "ringleader-workstations-inbound-only" })
}

# The VPC's default security group, emptied when restrict_default_security_group is set.
#
# AWS creates this group with every VPC, and it cannot be deleted. It starts out allowing all
# outbound traffic, and all inbound traffic from anything else that carries the group. This
# resource creates nothing. Terraform takes over the group AWS created, removes every rule it
# finds, and replaces the group's tags with the ones below. From then on it keeps exactly the rules
# declared here, which are none.
#
# Both lists are assigned an empty list, and that is load-bearing. The provider reads them in
# attributes-as-blocks mode, where a list with no assignment is one Terraform does not manage.
# Without the assignment the group would be emptied once, and a rule added to it later by hand
# would stay.
#
# Off by default, because emptying the group cuts the traffic of whatever carries it. A
# workstation that names no security group carries this one, as any EC2 instance launched without
# one does, and gets its outbound traffic from it.
#
# Removing this resource does not put the rules back. Terraform forgets the group and leaves it as
# it is.
resource "aws_default_security_group" "workstations" {
  count  = var.create_network && var.restrict_default_security_group ? 1 : 0
  vpc_id = aws_vpc.workstations[0].id

  ingress = []
  egress  = []

  tags = merge(var.tags, { Name = "ringleader-workstations-default" })
}

# NAT gateway, for anything on this VPC without a public IP: a workstation created with
# providerConfig.aws.assignPublicIp: false, and the gateway subnet below.
#
# It lives in the public subnet (that is where a NAT gateway has to be) and is reached
# through the private route table, which is what actually gives a private instance egress.
# On by default, and the one default here that costs money -- it bills per hour plus $0.045
# per GB processed, whether or not anything uses it. Set it false if every workstation gets a
# public IP (the default), which the internet gateway already serves for free.
resource "aws_eip" "nat" {
  count  = var.create_network && var.create_nat_gateway ? 1 : 0
  domain = "vpc"
  tags   = merge(var.tags, { Name = "ringleader-nat" })
}

resource "aws_nat_gateway" "workstations" {
  count         = var.create_network && var.create_nat_gateway ? 1 : 0
  allocation_id = aws_eip.nat[0].id
  subnet_id     = aws_subnet.workstations[0].id
  tags          = merge(var.tags, { Name = "ringleader-workstations" })
  depends_on    = [aws_internet_gateway.workstations]
}

# The private route table. Nothing used the NAT gateway before this existed, so a "private"
# workstation had no egress at all; associate any subnet that should reach the internet
# without a public IP with this table.
resource "aws_route_table" "private" {
  count  = var.create_network && var.create_nat_gateway ? 1 : 0
  vpc_id = aws_vpc.workstations[0].id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.workstations[0].id
  }

  tags = merge(var.tags, { Name = "ringleader-private" })
}

# Where the DNS / HTTPS proxy VM runs -- created empty, and on by default.
#
# Ringleader's egress control points workstations at a proxy that reads the hostname off each
# connection and allows or refuses it, and it builds that VM itself once you hand this subnet's
# id back as Edge.spec.subnet -- and none before that: a route table attaches per subnet
# and replaces the default route of everything in it, so a proxy sitting in a subnet it steers
# would route its own egress into itself. A subnet of its own also means the security-group rules
# that permit workstation -> proxy traffic can name one stable range instead of one instance's
# address. AWS does not bill for a subnet.
#
# It is PUBLIC, routed through the internet gateway, and that is the cost decision rather
# than a convenience. The proxy carries a fleet's whole outbound volume; internet ingress is
# free on every cloud, and a proxy with its own public address pays nothing for it. Sending
# the same traffic through a managed NAT gateway instead meters it at $0.045/GB, which at 10
# TB/month is several hundred dollars for bytes the proxy could have taken for free.
#
# It also sits in the same availability zone as the workstations subnet: AWS charges cross-AZ
# traffic in BOTH directions, so a misplaced proxy costs more than the instance running it.
resource "aws_subnet" "gateway" {
  count                   = var.create_network && var.create_gateway_subnet ? 1 : 0
  vpc_id                  = aws_vpc.workstations[0].id
  cidr_block              = local.gateway_subnet_cidr
  availability_zone       = coalesce(var.availability_zone, data.aws_availability_zones.available[0].names[0])
  map_public_ip_on_launch = true
  tags                    = merge(var.tags, { Name = "ringleader-gateway" })
}

# Its own route table rather than a share of the workstations one. Same routes today, but the
# proxy's subnet is where a per-policy route eventually lands, and splitting it now means that
# change never has to touch the subnet the workstations are on.
resource "aws_route_table" "gateway" {
  count  = var.create_network && var.create_gateway_subnet ? 1 : 0
  vpc_id = aws_vpc.workstations[0].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.workstations[0].id
  }

  tags = merge(var.tags, { Name = "ringleader-gateway" })
}

resource "aws_route_table_association" "gateway" {
  count          = var.create_network && var.create_gateway_subnet ? 1 : 0
  subnet_id      = aws_subnet.gateway[0].id
  route_table_id = aws_route_table.gateway[0].id
}

# And a home for the WORKSTATIONS that gateway governs -- also empty, also on by default.
#
# A gateway steers a whole subnet and serves only the boxes it holds a policy for, so a steered
# subnet has to hold governed boxes and nothing else. ringleader-workstations above is where
# every workstation in the VPC goes, governed or not; steering that one would take the egress
# of every box in it that has no policy. Hence a second range.
#
# It has NO ROUTE TABLE, and that is the point rather than an omission. Ringleader claims the
# subnet by creating its own table and associating it, and it refuses a subnet that already
# carries one: taking over an existing association needs ec2:ReplaceRouteTableAssociation, which
# is in no grant here, and nothing could put the customer's association back afterwards. So the
# subnet is handed over unclaimed.
#
# Two consequences worth knowing before you put a box in it:
#
#   - Until a gateway steers it, this subnet falls back to the VPC's MAIN route table, which
#     carries only the local route. A workstation in here has no egress at all and will not
#     converge. That is the fail-safe direction -- a governed box egresses through its gateway
#     or not at all -- but the gateway has to exist first.
#   - Once steering lands, 0.0.0.0/0 points at the gateway's interface, which is also the reply
#     path for anything dialling the box from OUTSIDE the VPC. Reach a governed workstation on
#     its private address (VPN / peering / Direct Connect), and create it with
#     providerConfig.aws.assignPublicIp: false -- which is why this subnet, unlike the
#     workstations one, does not hand out public IPs.
resource "aws_subnet" "governed" {
  count                   = var.create_network && var.create_governed_subnet ? 1 : 0
  vpc_id                  = aws_vpc.workstations[0].id
  cidr_block              = local.governed_subnet_cidr
  availability_zone       = coalesce(var.availability_zone, data.aws_availability_zones.available[0].names[0])
  map_public_ip_on_launch = false
  tags                    = merge(var.tags, { Name = "ringleader-governed" })
}

# More governed subnets, one per additional_governed_subnets entry, or the derived three when it is
# null. Each is built exactly like the one above. A gateway steers a whole subnet and a subnet belongs
# to one Ringleader namespace, so a second namespace running its own gateway needs a governed subnet of
# its own. Keyed by the label rather than by position, so adding or removing one entry leaves every
# other subnet in place.
resource "aws_subnet" "governed_additional" {
  for_each                = var.create_network ? local.additional_governed_subnets : {}
  vpc_id                  = aws_vpc.workstations[0].id
  cidr_block              = each.value
  availability_zone       = coalesce(var.availability_zone, data.aws_availability_zones.available[0].names[0])
  map_public_ip_on_launch = false
  tags                    = merge(var.tags, { Name = "ringleader-governed-${each.key}" })
}

# --- Flow logs for the VPC, off unless create_flow_logs is set --------------------------------
#
# All traffic in the VPC, accepted and rejected, recorded by AWS itself and delivered to a CloudWatch
# Logs group this module creates. The group, the flow log and the role that delivers
# into the group are the customer's audit record of the network, so none of them is Ringleader's:
# the role Ringleader assumes holds no CloudWatch Logs permission, and this role cannot be assumed
# by Ringleader at all. It is off by default because it bills, per GB ingested and stored, and
# grants Ringleader nothing.
#
# The delivery role is the one other IAM role in this module, and the trust guard in this repository
# holds it to its shape: the VPC Flow Logs service is its only principal, through its own trust
# document, pinned to this account. It sits at the default path, outside the default
# workstation_identity_path, and EC2 could not assume it anyway. name_prefix rather than name,
# because an IAM role is global and a second region's landing pad declares a second one.

resource "aws_cloudwatch_log_group" "flow_logs" {
  count             = var.create_network && var.create_flow_logs ? 1 : 0
  name              = var.flow_log_group_name
  retention_in_days = var.flow_log_retention_days
  tags              = merge(var.tags, { Name = var.flow_log_group_name })
}

# The confused-deputy conditions AWS recommends for this role: the service may assume it only for a
# flow log in this account and region. The flow log's own id does not exist until after the role, so
# the ARN ends in the wildcard AWS documents for that case.
data "aws_iam_policy_document" "flow_logs_trust" {
  count = var.create_network && var.create_flow_logs ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${data.aws_partition.current.partition}:ec2:${local.region}:${data.aws_caller_identity.current.account_id}:vpc-flow-log/*"]
    }
  }
}

# The five actions AWS documents as the minimum for flow log delivery. Four are scoped to the one log
# group and its streams. logs:DescribeLogGroups cannot be: it authorizes against no resource type, so
# it takes "*". It lists log groups and their settings and reads no log events. A flow log whose role
# lacks an action AWS lists reports only "Access error".
data "aws_iam_policy_document" "flow_logs_delivery" {
  count = var.create_network && var.create_flow_logs ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = [
      aws_cloudwatch_log_group.flow_logs[0].arn,
      "${aws_cloudwatch_log_group.flow_logs[0].arn}:log-stream:*",
    ]
  }

  statement {
    effect    = "Allow"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "flow_logs" {
  count              = var.create_network && var.create_flow_logs ? 1 : 0
  name_prefix        = "ringleader-flow-logs-"
  description        = "Lets VPC Flow Logs deliver the ringleader-workstations VPC's flow records to its log group."
  assume_role_policy = data.aws_iam_policy_document.flow_logs_trust[0].json
  tags               = var.tags
}

resource "aws_iam_role_policy" "flow_logs" {
  count  = var.create_network && var.create_flow_logs ? 1 : 0
  name   = "deliver-flow-logs"
  role   = aws_iam_role.flow_logs[0].id
  policy = data.aws_iam_policy_document.flow_logs_delivery[0].json
}

resource "aws_flow_log" "workstations" {
  count                = var.create_network && var.create_flow_logs ? 1 : 0
  vpc_id               = aws_vpc.workstations[0].id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow_logs[0].arn
  iam_role_arn         = aws_iam_role.flow_logs[0].arn
  tags                 = merge(var.tags, { Name = "ringleader-workstations" })
}
