# A customer who sets ONLY the required variables must get every Ringleader feature.
#
# This is the property the module's own README promises — "each one is a single variable away from
# off" — stated as a test rather than as prose. Nothing else guards it: a default flipped to false
# in a later change would plan cleanly, pass every other test here, and be discovered by a customer
# who onboarded and then found the feature they were told they had was not granted.
#
# Nothing here touches AWS: the providers are mocked and only `plan` is ever run.

mock_provider "aws" {}
mock_provider "tls" {}

# The same data overrides the sibling test uses. They are scaffolding, not subject matter: the
# module reads a real TLS chain and real IAM policy documents, none of which a mocked provider can
# produce, and none of which this test is about.
override_data {
  target = data.tls_certificate.issuer
  values = {
    certificates = [{ sha1_fingerprint = "9e99a48a9960b14926bb7f3b02e22da2b0ab7280" }]
  }
}

override_data {
  target = data.aws_availability_zones.available[0]
  values = { names = ["a", "b"] }
}

override_data {
  target = data.aws_iam_policy_document.trust
  values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
}

override_data {
  target = data.aws_iam_policy_document.permissions
  values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
}

override_data {
  target = data.aws_region.current
  values = { region = "us-east-1" }
}

variables {
  ringleader_issuer_url = "https://oidc-app.example.test"
  org_uid               = "00000000-0000-4000-8000-000000000000"
  region_indexes        = { "us-east-1" = 0 }
}

run "every_capability_is_on_by_default" {
  command = plan

  assert {
    condition     = var.enable_egress_control
    error_message = "enable_egress_control defaults to false: a customer onboarding on the documented happy path would grant nothing for egress policies, and would discover it only when a policy failed to enforce."
  }

  assert {
    condition     = var.enable_workstation_identities
    error_message = "enable_workstation_identities defaults to false: a workstation that declares an identity would fail to start on a default onboarding."
  }

  assert {
    condition     = var.enable_artifact_storage
    error_message = "enable_artifact_storage defaults to false: a namespace that declared a Storage object naming a destination here would be refused, and the customer's transcripts would keep landing in Ringleader's own bucket after they had been told otherwise."
  }

  assert {
    condition     = var.create_network
    error_message = "create_network defaults to false: a customer following the happy path would get no landing pad and no subnet to hand back."
  }

  assert {
    condition     = var.create_gateway_subnet
    error_message = "create_gateway_subnet defaults to false: the DNS/HTTPS proxy would have nowhere to live, and carving its range later means renumbering."
  }

  assert {
    condition     = var.create_governed_subnet
    error_message = "create_governed_subnet defaults to false: an AWS route table attaches per SUBNET, so a gateway steers every box in the one it is given. Without this subnet there is nowhere to put governed workstations that is not shared with ungoverned ones, and steering the shared one takes the egress of every box in it without a policy."
  }
}

# create_nat_gateway is the ONE default that bills, and it is on deliberately: without it a
# workstation created with assignPublicIp:false has no egress at all. Asserted so that turning it
# off is a decision someone makes and defends, not a quiet cost saving that strands private boxes.
# One account can serve several Ringleader organizations, and the managed artifact grant is bounded
# by a bucket-name pattern rather than by a scope. So a second organization has to be able to narrow
# that pattern, which is only possible if the label reaches the ARNs.
run "a_second_organization_can_narrow_the_managed_artifact_grant" {
  command = plan

  variables {
    artifact_storage_bucket_prefix = "0192f5bf"
  }

  assert {
    condition     = anytrue([for a in output.actions_granted : strcontains(a, ":s3:::ringleader-0192f5bf*")])
    error_message = "artifact_storage_bucket_prefix does not reach the artifact-storage ARNs, so two organizations in one account still share the managed grant: ${join(" | ", output.actions_granted)}"
  }

  assert {
    condition     = !anytrue([for a in output.actions_granted : strcontains(a, ":s3:::ringleader-*")])
    error_message = "The wider ringleader-* bound survives beside the narrowed one, so the grant still reaches every Ringleader-named bucket in the account and the narrowing buys nothing."
  }
}

# The separation two organizations get rests on every label being the SAME length: the bound is a
# prefix match, so a shorter label covers every longer one that starts with it.
run "an_artifact_label_of_the_wrong_length_is_refused" {
  command = plan

  variables {
    artifact_storage_bucket_prefix = "acme"
  }

  expect_failures = [var.artifact_storage_bucket_prefix]
}

run "the_one_default_that_costs_money_is_on_deliberately" {
  command = plan

  assert {
    condition     = var.create_nat_gateway
    error_message = "create_nat_gateway defaults to false. It bills hourly plus $0.045/GB, so turning it off is tempting -- but a workstation with assignPublicIp:false then has no egress at all and never converges. If this is being changed on purpose, change this assertion and say why in the same commit."
  }

  assert {
    condition     = var.artifact_storage_bucket == ""
    error_message = "artifact_storage_bucket has a non-empty default, which silently takes the NAMED width. The default width has to be the managed one: it is the only one that works without the customer having created anything, and a default naming a destination would be a default naming one nobody has."
  }

  assert {
    condition     = var.artifact_storage_bucket_prefix == ""
    error_message = "artifact_storage_bucket_prefix has a non-empty default. It narrows the managed grant's bucket-name bound, so a default would narrow it under every landing pad that has already applied one, and the grant would then match no bucket they have."
  }

  assert {
    condition     = anytrue([for a in output.actions_granted : strcontains(a, ":s3:::ringleader-*")])
    error_message = "The managed grant's bucket ARNs are not bounded to s3:::ringleader-* on the defaults. That bound is the only thing between the buckets Ringleader made and every bucket in the account, and Ringleader compiles the same literal."
  }

  assert {
    condition     = length(var.ssh_source_ranges) == 0
    error_message = "ssh_source_ranges has a non-empty default. Opening TCP 22 is not a decision this module may make for an operator: 0.0.0.0/0 exposes every workstation, and any narrower guess locks them out of boxes that come up healthy and unreachable."
  }
}

# An empty range list must CLOSE both workstation groups rather than stop managing them.
#
# The provider reads `ingress` in attributes-as-blocks mode, where a configuration carrying no block
# at all means "Terraform does not manage ingress" rather than "there is no ingress". So a `dynamic`
# block that produces nothing leaves whatever a previous apply opened in place: a customer who
# cleared ssh_source_ranges to close TCP 22 would keep it open, on every workstation, with a green
# plan and nothing to read. The groups therefore ASSIGN their rule list, which states the empty one
# too, and this asserts that they still do.
run "an_empty_range_list_closes_both_workstation_groups" {
  command = plan

  variables {
    create_network              = true
    ssh_source_ranges           = []
    secondary_ssh_source_ranges = []
  }

  assert {
    condition     = length(aws_security_group.workstations[0].ingress) == 0
    error_message = "The workstations group does not state an empty ingress list when ssh_source_ranges is empty. If this became a `dynamic` block again, the provider stops managing ingress and a rule an earlier apply opened stays open."
  }

  assert {
    condition     = length(aws_security_group.workstations_inbound_only[0].ingress) == 0
    error_message = "The inbound-only group does not state an empty ingress list when ssh_source_ranges is empty. The two groups are deliberately identical on ingress, so they close together or a workstation is reachable depending on which id was handed back."
  }
}

# Growing a root volume, and the read that reports a grow's state, asserted on the output a customer
# reads to audit what the role holds. Both actions reach it through the same lists the policy is
# built from, so an entry dropped from either list shows up here.
run "the_default_role_can_grow_a_root_volume_and_read_its_state" {
  command = plan

  assert {
    condition     = contains(output.actions_granted, "ec2:ModifyVolume")
    error_message = "actions_granted does not list ec2:ModifyVolume on the defaults, so raising a workstation's rootVolumeGiB is refused, and the only way to a larger root volume is recreating the workstation at that size."
  }

  assert {
    condition     = contains(output.actions_granted, "ec2:DescribeVolumesModifications")
    error_message = "actions_granted does not list ec2:DescribeVolumesModifications on the defaults, so a later Ringleader that waits for a grow to reach completed would ask every customer to apply this module again."
  }
}

# The two reads behind the list of instance types a person picks from, asserted on the same output.
run "the_default_role_can_list_instance_types_by_zone" {
  command = plan

  assert {
    condition = alltrue([
      for action in ["ec2:DescribeInstanceTypes", "ec2:DescribeInstanceTypeOfferings"] : contains(output.actions_granted, action)
    ])
    error_message = "actions_granted does not list both instance-type reads on the defaults. Without the offerings read, the list covers the whole region and can name a type the workstation's availability zone does not offer."
  }
}

# Turning nested virtualization on or off for an existing workstation, asserted on the same output.
# The action reaches it through lifecycle_actions, the list the policy is built from.
run "the_default_role_can_change_nested_virtualization" {
  command = plan

  assert {
    condition     = contains(output.actions_granted, "ec2:ModifyInstanceCpuOptions")
    error_message = "actions_granted does not list ec2:ModifyInstanceCpuOptions on the defaults, so EC2 refuses to turn nestedVirtualization on or off for an existing workstation, and the only way to change it is to recreate the workstation."
  }
}

# Workstation identities, asserted on the output a customer reads to audit what the role holds. On
# the defaults the role may create and delete the roles and instance profiles workstations run as,
# attach managed policies to them, list them, and put a profile on an existing instance. Switched off,
# it holds no IAM action at all.
run "the_default_role_can_manage_workstation_identities" {
  command = plan

  assert {
    condition = alltrue([for a in [
      "iam:PassRole -- roles under /ringleader-workstations/, to ec2.amazonaws.com only",
      "iam:CreateRole", "iam:DeleteRole", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
      "iam:CreateInstanceProfile", "iam:DeleteInstanceProfile", "iam:AddRoleToInstanceProfile",
      "iam:RemoveRoleFromInstanceProfile", "iam:ListRoles", "iam:ListInstanceProfiles",
      "ec2:AssociateIamInstanceProfile", "ec2:ReplaceIamInstanceProfileAssociation",
      "ec2:DisassociateIamInstanceProfile", "ec2:DescribeIamInstanceProfileAssociations",
    ] : contains(output.actions_granted, a)])
    error_message = "actions_granted on the defaults lacks one of the actions that create, attach, list or delete a workstation's IAM role and instance profile, or that put the profile on an instance."
  }
}

run "workstation_identities_off_grants_no_iam_action" {
  command = plan

  variables {
    enable_workstation_identities = false
  }

  assert {
    condition     = length([for a in output.actions_granted : a if startswith(a, "iam:") || strcontains(a, "IamInstanceProfile")]) == 0
    error_message = "enable_workstation_identities = false still grants an IAM or instance-profile action, so a customer who opted out of workstation identities still lets Ringleader change IAM in their account."
  }
}

# Flow logs are the one network piece that is OFF by default, and on purpose: they bill for every GB
# CloudWatch Logs ingests and stores, and they grant Ringleader nothing, so a customer who never asked
# for them must not start paying. Asserted on the resources as well as the variable, so a count that
# stops following the switch is caught too.
run "flow_logs_stay_off_until_asked_for" {
  command = plan

  assert {
    condition     = var.create_flow_logs == false
    error_message = "create_flow_logs defaults to true. Flow logs bill per GB ingested and stored and grant Ringleader nothing, so every customer who re-applies would start paying for logs they never asked for."
  }

  assert {
    condition     = length(aws_flow_log.workstations) == 0 && length(aws_cloudwatch_log_group.flow_logs) == 0 && length(aws_iam_role.flow_logs) == 0
    error_message = "A flow log, its log group or its delivery role is planned on the defaults, so a customer who never set create_flow_logs gets a changed plan and a new bill."
  }
}

# Switched on, the VPC gets a flow log for ALL traffic, into a log group that keeps a year, delivered
# by a role only the VPC Flow Logs service can assume and that may write only to that group.
run "flow_logs_record_every_connection_for_a_year" {
  command = plan

  variables {
    create_flow_logs = true
  }

  override_data {
    target = data.aws_iam_policy_document.flow_logs_trust[0]
    values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }

  override_data {
    target = data.aws_iam_policy_document.flow_logs_delivery[0]
    values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }

  assert {
    condition     = length(aws_flow_log.workstations) == 1 && aws_flow_log.workstations[0].traffic_type == "ALL"
    error_message = "create_flow_logs = true does not plan one flow log recording ALL traffic. A flow log of ACCEPT or REJECT alone leaves half the connections out of the record a compliance scan asks for."
  }

  assert {
    condition     = aws_flow_log.workstations[0].log_destination_type == "cloud-watch-logs"
    error_message = "The flow log does not deliver to CloudWatch Logs, where its log group's retention is what keeps the records for a year."
  }

  assert {
    condition     = aws_cloudwatch_log_group.flow_logs[0].retention_in_days == 365
    error_message = "The flow log group does not keep its records for 365 days by default: got ${aws_cloudwatch_log_group.flow_logs[0].retention_in_days}."
  }

  assert {
    condition     = aws_cloudwatch_log_group.flow_logs[0].name == "ringleader-workstations-flow-logs"
    error_message = "The flow log group's default name moved. It is the name every landing pad that already turned flow logs on carries, and a rename here replaces the group and discards its records: got ${aws_cloudwatch_log_group.flow_logs[0].name}."
  }

  assert {
    condition     = aws_iam_role.flow_logs[0].path == null || aws_iam_role.flow_logs[0].path == "/"
    error_message = "The delivery role is not at the default path. Under workstation_identity_path the workstation identity grants would reach it, and Ringleader could pass, change or delete it."
  }
}

# A log group name is unique per account and region, so a second Ringleader organization onboarding
# into the same one has to rename the group. That is only possible if the name reaches the resource.
run "a_second_organization_can_rename_the_flow_log_group" {
  command = plan

  variables {
    create_flow_logs    = true
    flow_log_group_name = "ringleader-workstations-flow-logs-two"
  }

  override_data {
    target = data.aws_iam_policy_document.flow_logs_trust[0]
    values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }

  override_data {
    target = data.aws_iam_policy_document.flow_logs_delivery[0]
    values = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }

  assert {
    condition     = aws_cloudwatch_log_group.flow_logs[0].name == "ringleader-workstations-flow-logs-two"
    error_message = "flow_log_group_name does not reach the log group, so two organizations in one account and region still collide on it: got ${aws_cloudwatch_log_group.flow_logs[0].name}."
  }

  assert {
    condition     = aws_cloudwatch_log_group.flow_logs[0].tags["Name"] == "ringleader-workstations-flow-logs-two"
    error_message = "The log group's Name tag still carries the old literal, so two groups in one account would be tagged alike."
  }
}

# The switch cannot log a network this module did not create. It is refused, because a plan that
# creates nothing would let a customer who set it for a compliance scan believe the VPC was logged.
run "flow_logs_without_the_network_are_refused" {
  command = plan

  variables {
    create_network   = false
    create_flow_logs = true
  }

  expect_failures = [data.aws_region.current]
}

# The VPC's default security group is left as it is unless the customer asks. A workstation that
# names no security group carries that group and gets its outbound traffic from it. A default that
# emptied the group would cut that traffic on the next apply of an existing landing pad.
run "the_default_security_group_is_left_alone_until_asked_for" {
  command = plan

  assert {
    condition     = var.restrict_default_security_group == false
    error_message = "restrict_default_security_group defaults to true. Every customer who re-applies would have the VPC's default security group emptied, and a workstation that names no security group would lose its outbound traffic."
  }

  assert {
    condition     = length(aws_default_security_group.workstations) == 0
    error_message = "The VPC's default security group is planned on the defaults, so a customer who never set restrict_default_security_group has its rules removed on the next apply."
  }
}

# Switched on, the module takes over the default group and declares no rule in either direction.
# Both lists must be known and empty in the plan: an unassigned list is one Terraform does not
# manage, so a rule added to the group later would stay.
run "the_default_security_group_is_emptied_when_asked_for" {
  command = plan

  variables {
    restrict_default_security_group = true
  }

  assert {
    condition     = length(aws_default_security_group.workstations) == 1
    error_message = "restrict_default_security_group = true does not plan the VPC's default security group, so the switch changes nothing."
  }

  assert {
    condition     = length(aws_default_security_group.workstations[0].ingress) == 0
    error_message = "The default security group is planned with an inbound rule. A compliance scan fails the group while it allows any traffic."
  }

  assert {
    condition     = length(aws_default_security_group.workstations[0].egress) == 0
    error_message = "The default security group is planned with an outbound rule. A compliance scan fails the group while it allows any traffic."
  }
}

# The switch cannot empty the default group of a VPC this module did not create. It is refused,
# because a plan that changes nothing would let a customer who set it for a compliance scan believe
# the group was empty.
run "restricting_the_default_group_without_the_network_is_refused" {
  command = plan

  variables {
    create_network                  = false
    restrict_default_security_group = true
  }

  expect_failures = [data.aws_region.current]
}

# Reading and canceling a spot request, asserted on the output a customer reads to audit the role.
run "the_default_role_can_read_and_cancel_spot_requests" {
  command = plan

  assert {
    condition = alltrue([
      for action in ["ec2:DescribeSpotInstanceRequests", "ec2:CancelSpotInstanceRequests"] : contains(output.actions_granted, action)
    ])
    error_message = "actions_granted does not list both spot request actions on the defaults. Without the cancel, a persistent spot request outlives its workstation, and EC2 can launch another instance for it."
  }

  assert {
    condition     = !contains(output.actions_granted, "iam:CreateServiceLinkedRole")
    error_message = "The role may create service-linked roles. The customer creates EC2's spot role, and Ringleader's role does not need that permission."
  }
}

# A spot request can carry the user data of the instance it launches, so its read belongs with the
# region-bounded user-data read and never with the unbounded reads.
run "the_spot_request_read_takes_the_region_bound" {
  command = plan

  assert {
    condition     = contains(local.user_data_read_actions, "ec2:DescribeSpotInstanceRequests") && !contains(local.describe_actions, "ec2:DescribeSpotInstanceRequests")
    error_message = "ec2:DescribeSpotInstanceRequests is not in user_data_read_actions alone, so allowed_regions does not limit whose spot user data the role can read."
  }
}

# An account holds one AWSServiceRoleForEC2Spot, so creating it by default would fail the next apply
# of every customer whose account has it.
run "the_spot_service_linked_role_is_not_created_until_asked_for" {
  command = plan

  assert {
    condition     = length(aws_iam_service_linked_role.spot) == 0
    error_message = "AWSServiceRoleForEC2Spot is planned on the defaults, so the next apply fails in every account that already has it."
  }
}

run "the_spot_service_linked_role_is_created_when_asked_for" {
  command = plan

  variables {
    create_spot_service_linked_role = true
  }

  assert {
    condition     = length(aws_iam_service_linked_role.spot) == 1 && aws_iam_service_linked_role.spot[0].aws_service_name == "spot.amazonaws.com"
    error_message = "create_spot_service_linked_role = true does not plan the service-linked role of spot.amazonaws.com, so EC2 still refuses a spot launch."
  }
}
