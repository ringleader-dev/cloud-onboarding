#!/usr/bin/env bash
#
# Ringleader AWS onboarding via the aws CLI + CloudFormation (OIDC federation, keyless).
# Idempotent -- safe to re-run (it updates the stack in place).
#
# It derives every org-specific value, recomputes the issuer's TLS thumbprint from the
# live chain, substitutes the one placeholder CloudFormation cannot parameterize (the
# trust-policy condition keys), and deploys the stack.
#
# Configure via env vars:
#   ISSUER_URL   Ringleader issuer origin, no trailing slash   (required)
#                  e.g. https://oidc-app.ringleader.dev
#   ORG_UID      your Ringleader organization id (a UUID)      (required)
#   REGION       AWS region for the stack + workstations       (default: us-east-1)
#   REGION_INDEX which /16 this region's landing pad takes:     (REQUIRED when
#                the VPC gets 10.(60 + REGION_INDEX).0.0/16      CREATE_NETWORK=true)
#                and every subnet is carved out of it. Give
#                your FIRST region 0 -- that is the range this
#                template has always created, so an existing
#                stack is unchanged -- and the next region 1.
#                Never reuse an index: two regions on one range
#                can never be peered, and the only remedy is to
#                renumber and re-onboard.
#   STACK_NAME   CloudFormation stack name                     (default: ringleader-onboarding)
#   ROLE_NAME    IAM role name Ringleader assumes              (default: ringleader-workstations)
#   CREATE_NETWORK  true|false: create a landing-pad network   (default: true)
#   SSH_SOURCE_CIDR a single CIDR allowed to SSH (network on)  (default: empty = no rule of your own)
#   SECONDARY_SSH_SOURCE_CIDR
#                a single CIDR allowed to reach the secondary SSH
#                port, for workstation types that run their own SSH
#                daemon inside the instance. "none" creates no
#                rule for it                   (default: same as SSH_SOURCE_CIDR)
#   ALLOWED_REGION  bound the role to one region (optional)    (default: $REGION)
#   EGRESS_CONTROL  true|false: let Ringleader manage the security
#                groups that restrict where workstations connect (default: true)
#   EGRESS_VPC_ID   VPC to confine those permissions to; leave empty
#                when CREATE_NETWORK=true                       (default: empty)
#   CREATE_NAT_GATEWAY  true|false: NAT gateway + private route
#                table, for instances with no public IP. Bills
#                hourly plus $0.045/GB                           (default: true)
#   CREATE_GATEWAY_SUBNET  true|false: reserve a public subnet and
#                route table for the egress gateway VM         (default: true)
#   GATEWAY_SUBNET_CIDR  override its CIDR; empty derives the
#                241st /24 of the VPC range                      (default: empty)
#   CREATE_GOVERNED_SUBNET  true|false: reserve the subnet the
#                workstations a gateway GOVERNS go in            (default: true)
#   GOVERNED_SUBNET_CIDR  override its CIDR; empty derives the
#                15th /20 of the VPC range                       (default: empty)
#   ADDITIONAL_GOVERNED_SUBNETS  up to six more governed subnets, one per
#                namespace that runs its own gateway, as label=cidr
#                pairs separated by commas. A pair's position is its
#                slot, so leave a gap (a,,c) to remove one. "none"
#                removes them all. Unset makes three when the stack
#                gets its network, and later keeps the stack's  (default: unset)
#   CREATE_FLOW_LOGS  true|false: record VPC flow logs for the VPC
#                into a CloudWatch Logs group this stack creates.
#                Bills per GB ingested and stored. Needs
#                CREATE_NETWORK=true. false deletes the log group
#                and its records               (default: unset, which keeps the stack's; off at creation)
#   FLOW_LOG_RETENTION_DAYS  days the log group keeps records; one
#                of the values CloudWatch Logs accepts
#                                              (default: unset, which keeps the stack's; 365 at creation)
#   FLOW_LOG_GROUP_NAME  name of the CloudWatch Logs group the flow
#                log delivers into. A group name is unique per account
#                and region, so a second organization onboarding into
#                the same one needs its own
#                                              (default: unset, which keeps the stack's; ringleader-workstations-flow-logs at creation)
#   RESTRICT_DEFAULT_SECURITY_GROUP  true|false: after the stack
#                deploys, remove every rule from the default security
#                group of the stack's VPC. Anything that carries that
#                group loses its traffic, and a workstation that names
#                no security group carries it. Needs
#                CREATE_NETWORK=true. false leaves the group as it is,
#                and does not put removed rules back      (default: false)
#   CREATE_SPOT_SERVICE_LINKED_ROLE  true|false: after the stack
#                deploys, create the role EC2 needs before it runs a
#                spot instance, AWSServiceRoleForEC2Spot, unless the
#                account already has it. One per account. false
#                leaves an existing role as it is         (default: false)
#   VPC_CIDR     override the whole VPC range; empty derives it
#                from REGION_INDEX                               (default: empty)
#   SUBNET_CIDR  override the workstations subnet; empty derives
#                the first /20 of the VPC range                  (default: empty)
#   WORKSTATION_IDENTITIES  true|false: let a workstation run as an
#                IAM role that Ringleader may create, attach any
#                managed policy to and delete, under the path
#                below. Use a dedicated account; false in a
#                shared one                                      (default: true)
#   WORKSTATION_IDENTITY_PATH  the IAM path those roles live under (default: /ringleader/)
#   ARTIFACT_STORAGE  true|false: let Ringleader hold artifact
#                payloads in an S3 bucket in THIS account         (default: true)
#   ARTIFACT_STORAGE_BUCKET_PREFIX  a short label of your own that the
#                managed width's buckets must carry in their name, narrowing
#                the grant from every ringleader-* bucket to only
#                ringleader-<this>*. Set it when one ACCOUNT serves several
#                Ringleader organizations                        (default: empty, the wider bound)
#   ARTIFACT_STORAGE_BUCKET  a bucket YOU created, to take the
#                narrower "named" width instead of letting
#                Ringleader create its own                        (default: empty, managed)
#
# The defaults grant what Ringleader needs for the features available today, so enabling one
# later does not mean a second onboarding pass. CREATE_NAT_GATEWAY is the only one that costs
# money -- set it false if every workstation gets a public IP, which the internet gateway
# already serves for free. It is independent of CREATE_GATEWAY_SUBNET, whose subnet is public.
#
set -euo pipefail

ISSUER_URL="${ISSUER_URL:?set ISSUER_URL to the Ringleader issuer origin, e.g. https://oidc-app.ringleader.dev}"
ORG_UID="${ORG_UID:?set ORG_UID to your Ringleader organization id, a UUID}"
REGION="${REGION:-us-east-1}"
STACK_NAME="${STACK_NAME:-ringleader-onboarding}"
ROLE_NAME="${ROLE_NAME:-ringleader-workstations}"
CREATE_NETWORK="${CREATE_NETWORK:-true}"
SSH_SOURCE_CIDR="${SSH_SOURCE_CIDR:-}"
# 2222 follows 22 unless you say otherwise: if you opened one to your engineers you almost
# certainly want the other open to the same people. "none" creates no rule for it.
SECONDARY_SSH_SOURCE_CIDR="${SECONDARY_SSH_SOURCE_CIDR:-$SSH_SOURCE_CIDR}"
if [ "$SECONDARY_SSH_SOURCE_CIDR" = "none" ]; then
  SECONDARY_SSH_SOURCE_CIDR=""
fi
ALLOWED_REGION="${ALLOWED_REGION:-$REGION}"
VPC_CIDR="${VPC_CIDR:-}"
SUBNET_CIDR="${SUBNET_CIDR:-}"

# The landing pad's /16 allocation. There is no default and there deliberately cannot be one:
# nothing here can tell a first region from a second, so a default would hand the second one the
# first one's range in silence, and two regions on one range can never be peered. An existing
# single-region stack keeps every range it has by passing 0.
REGION_INDEX="${REGION_INDEX:-}"
if [ "$CREATE_NETWORK" = "true" ] && [ -z "$VPC_CIDR" ] && [ -z "$REGION_INDEX" ]; then
  echo "set REGION_INDEX to which /16 this region's landing pad takes (0-9)." >&2
  echo "  REGION_INDEX=0 is 10.60.0.0/16, the range this template has always created --" >&2
  echo "  pass 0 for your FIRST region and 1 for the next, never the same index twice." >&2
  echo "  Or set VPC_CIDR to allocate the range yourself." >&2
  exit 1
fi
EGRESS_CONTROL="${EGRESS_CONTROL:-true}"
WORKSTATION_IDENTITIES="${WORKSTATION_IDENTITIES:-true}"
WORKSTATION_IDENTITY_PATH="${WORKSTATION_IDENTITY_PATH:-/ringleader/}"
ARTIFACT_STORAGE="${ARTIFACT_STORAGE:-true}"
ARTIFACT_STORAGE_BUCKET="${ARTIFACT_STORAGE_BUCKET:-}"
ARTIFACT_STORAGE_BUCKET_PREFIX="${ARTIFACT_STORAGE_BUCKET_PREFIX:-}"
EGRESS_VPC_ID="${EGRESS_VPC_ID:-}"
CREATE_NAT_GATEWAY="${CREATE_NAT_GATEWAY:-true}"
CREATE_GATEWAY_SUBNET="${CREATE_GATEWAY_SUBNET:-true}"
GATEWAY_SUBNET_CIDR="${GATEWAY_SUBNET_CIDR:-}"
CREATE_GOVERNED_SUBNET="${CREATE_GOVERNED_SUBNET:-true}"
GOVERNED_SUBNET_CIDR="${GOVERNED_SUBNET_CIDR:-}"
ADDITIONAL_GOVERNED_SUBNETS="${ADDITIONAL_GOVERNED_SUBNETS:-}"
# Flow logs are off when the stack is created: they bill and grant Ringleader nothing. Unlike the
# switches above, these three are passed only when set, so a later run that does not mention them
# keeps what the stack has. Turning flow logs off deletes the log group and every record in it, so
# only CREATE_FLOW_LOGS=false does that. Renaming the group replaces it, and the records in the old
# one go with it, so set FLOW_LOG_GROUP_NAME when you create the stack rather than afterwards.
CREATE_FLOW_LOGS="${CREATE_FLOW_LOGS:-}"
FLOW_LOG_RETENTION_DAYS="${FLOW_LOG_RETENTION_DAYS:-}"
FLOW_LOG_GROUP_NAME="${FLOW_LOG_GROUP_NAME:-}"
# The default security group belongs to the VPC and not to the stack, and CloudFormation removes no
# rule from it. So this is a step this script runs after the stack deploys, and not a parameter. It
# is checked here so a bad value stops the run before anything is deployed.
RESTRICT_DEFAULT_SECURITY_GROUP="${RESTRICT_DEFAULT_SECURITY_GROUP:-false}"
if [ "$RESTRICT_DEFAULT_SECURITY_GROUP" != "true" ] && [ "$RESTRICT_DEFAULT_SECURITY_GROUP" != "false" ]; then
  echo "RESTRICT_DEFAULT_SECURITY_GROUP must be true or false, not '${RESTRICT_DEFAULT_SECURITY_GROUP}'" >&2
  exit 1
fi
if [ "$RESTRICT_DEFAULT_SECURITY_GROUP" = "true" ] && [ "$CREATE_NETWORK" != "true" ]; then
  echo "RESTRICT_DEFAULT_SECURITY_GROUP=true needs CREATE_NETWORK=true: this script can empty the default security group only in the VPC the stack creates." >&2
  exit 1
fi
# An account holds at most one AWSServiceRoleForEC2Spot, and any other use of spot instances in the
# account shares it. So this is a step this script runs after the stack deploys, and not a stack
# resource: a stack that declared the role would fail in an account that already has it.
CREATE_SPOT_SERVICE_LINKED_ROLE="${CREATE_SPOT_SERVICE_LINKED_ROLE:-false}"
if [ "$CREATE_SPOT_SERVICE_LINKED_ROLE" != "true" ] && [ "$CREATE_SPOT_SERVICE_LINKED_ROLE" != "false" ]; then
  echo "CREATE_SPOT_SERVICE_LINKED_ROLE must be true or false, not '${CREATE_SPOT_SERVICE_LINKED_ROLE}'" >&2
  exit 1
fi

case "$ISSUER_URL" in
  https://*/) echo "ISSUER_URL must not end in a slash" >&2; exit 1 ;;
  https://*) ;;
  *) echo "ISSUER_URL must be an https origin" >&2; exit 1 ;;
esac
if ! printf '%s' "$ORG_UID" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'; then
  echo "ORG_UID must be a lowercase RFC-4122 UUID" >&2; exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ISSUER="${ISSUER_URL}/org/${ORG_UID}"                  # the OIDC provider Url + iss claim
AUDIENCE="${ISSUER}/aws"                               # the aud claim + OIDC client id
SUBJECT="org:${ORG_UID}"                               # the sub claim
OIDC_PROVIDER="${ISSUER#https://}"                     # host+path, for the condition keys
ISSUER_HOST="${ISSUER_URL#https://}"

# Recompute the thumbprint from the live TLS chain (SHA-1 of the chain's root CA).
THUMBPRINT="$(echo | openssl s_client -servername "$ISSUER_HOST" -connect "${ISSUER_HOST}:443" -showcerts 2>/dev/null \
  | awk 'BEGIN{c=0} /-----BEGIN CERTIFICATE-----/{c++} {cert[c]=cert[c]$0"\n"} END{printf "%s", cert[c]}' \
  | openssl x509 -fingerprint -sha1 -noout 2>/dev/null \
  | sed 's/.*=//; s/://g' | tr 'A-Z' 'a-z')"
if ! printf '%s' "$THUMBPRINT" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "failed to compute the issuer TLS thumbprint for ${ISSUER_HOST}" >&2; exit 1
fi

# The default subnets, as label:sixteenth pairs. Each takes one sixteenth of the VPC, counted from 0:
# a /20 on a /16. The Terraform module makes the same three.
DEFAULT_GOVERNED_BLOCKS="2:8,3:9,4:10"
# They are for a new network only. A network that exists keeps the subnets it has, because its free
# ranges may hold subnets this stack knows nothing of. The stack outputs SubnetId once it has a network.
# Only a missing stack may fail the lookup: any other failure stops the run with the error AWS gave.
if [ -z "$ADDITIONAL_GOVERNED_SUBNETS" ] && [ "$CREATE_NETWORK" = "true" ] && [ "$CREATE_GOVERNED_SUBNET" = "true" ] && [ "$EGRESS_CONTROL" = "true" ]; then
  if ! STACK_SUBNET="$(aws cloudformation describe-stacks --region "$REGION" --stack-name "$STACK_NAME" \
    --query "Stacks[0].Outputs[?OutputKey=='SubnetId'].OutputValue" --output text 2>&1)"; then
    if [[ "$STACK_SUBNET" != *"does not exist"* ]]; then
      echo "looking up stack ${STACK_NAME} failed, so nothing was deployed: ${STACK_SUBNET}" >&2
      exit 1
    fi
    STACK_SUBNET=""
  fi
  if [[ "$STACK_SUBNET" != *subnet-* ]]; then
    # The first range is the VPC's and the rest are ranges you gave its other subnets. A default that
    # overlaps one of those is left out. All are left out when a sixteenth of the VPC is smaller than the
    # /28 AWS allows, or when a range is not one this can read, which AWS refuses by itself.
    ADDITIONAL_GOVERNED_SUBNETS=$(awk -v pairs="$DEFAULT_GOVERNED_BLOCKS" -v smallest=28 \
      -v ranges="${VPC_CIDR:-10.$((60 + REGION_INDEX)).0.0/16} $SUBNET_CIDR $GOVERNED_SUBNET_CIDR $GATEWAY_SUBNET_CIDR" '
      function size(cidr,  part) { split(cidr, part, "/"); return 2 ^ (32 - part[2]) }
      function low_end(cidr,  part) {
        split(cidr, part, /[.\/]/)
        return int((((part[1] * 256 + part[2]) * 256 + part[3]) * 256 + part[4]) / size(cidr)) * size(cidr)
      }
      BEGIN {
        count = split(ranges, range, " ")
        for (i = 1; i <= count; i++) if (range[i] !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/) exit
        split(range[1], net, "/")
        bits = net[2] + 4
        if (bits > smallest) exit
        step = 2 ^ (32 - bits)
        wanted = split(pairs, pair, ",")
        for (p = 1; p <= wanted; p++) {
          split(pair[p], want, ":")
          start = low_end(range[1]) + want[2] * step
          free = 1
          for (i = 2; i <= count; i++) {
            low = low_end(range[i])
            if (start < low + size(range[i]) && low < start + step) free = 0
          }
          if (!free) continue
          out = out sep want[1] "=" int(start / 16777216) "." int(start / 65536) % 256 "." int(start / 256) % 256 "." start % 256 "/" bits
          sep = ","
        }
        print out
      }')
  fi
fi

echo ">> region:        $REGION"
echo ">> issuer:        $ISSUER"
echo ">> audience:      $AUDIENCE"
echo ">> subject:       $SUBJECT"
echo ">> thumbprint:    $THUMBPRINT"
echo ">> create network:$CREATE_NETWORK  ssh cidr: ${SSH_SOURCE_CIDR:-<none>}"
echo ">> secondary ssh cidr: ${SECONDARY_SSH_SOURCE_CIDR:-<none>}"
echo ">> egress control:$EGRESS_CONTROL  vpc: ${EGRESS_VPC_ID:-<the one this stack creates>}"
echo ">> gateway subnet:$CREATE_GATEWAY_SUBNET  governed subnet: $CREATE_GOVERNED_SUBNET  nat: $CREATE_NAT_GATEWAY"
echo ">> additional governed subnets: ${ADDITIONAL_GOVERNED_SUBNETS:-<unchanged>}"
echo ">> flow logs:     ${CREATE_FLOW_LOGS:-<unchanged>}  retention days: ${FLOW_LOG_RETENTION_DAYS:-<unchanged>}"
echo ">> flow log group:${FLOW_LOG_GROUP_NAME:-<unchanged>}"
echo ">> restrict default security group: $RESTRICT_DEFAULT_SECURITY_GROUP"
echo ">> create spot service-linked role: $CREATE_SPOT_SERVICE_LINKED_ROLE"
echo ">> artifact storage:${ARTIFACT_STORAGE}  bucket: ${ARTIFACT_STORAGE_BUCKET:-<managed>}  managed-name label: ${ARTIFACT_STORAGE_BUCKET_PREFIX:-<unchanged>}"

# Substitute the one placeholder CloudFormation cannot parameterize (a condition KEY).
# All four CIDR overrides are passed ONLY when set. `aws cloudformation deploy` keeps a stack's
# existing value for a parameter it is not given, so an operator who created the stack by hand with
# their own range keeps it across a deploy.sh run. Passing an empty string instead would look like
# "derive it" and silently renumber them on the next run -- and an AWS::EC2::VPC or ::Subnet
# CidrBlock change is a REPLACEMENT: the landing pad and every workstation in it. Empty is the
# template's own default, so a first deploy still derives.
#
# `if`, not `x && y`: this script runs under `set -e`, where a `&&` list whose test is false is a
# non-zero statement and kills the run.
CIDR_OVERRIDES=()
if [ -n "$VPC_CIDR" ]; then
  CIDR_OVERRIDES+=("VpcCidr=$VPC_CIDR")
fi
if [ -n "$SUBNET_CIDR" ]; then
  CIDR_OVERRIDES+=("SubnetCidr=$SUBNET_CIDR")
fi
if [ -n "$GATEWAY_SUBNET_CIDR" ]; then
  CIDR_OVERRIDES+=("GatewaySubnetCidr=$GATEWAY_SUBNET_CIDR")
fi
if [ -n "$GOVERNED_SUBNET_CIDR" ]; then
  CIDR_OVERRIDES+=("GovernedSubnetCidr=$GOVERNED_SUBNET_CIDR")
fi
if [ -n "$CREATE_FLOW_LOGS" ]; then
  CIDR_OVERRIDES+=("CreateFlowLogs=$CREATE_FLOW_LOGS")
fi
if [ -n "$FLOW_LOG_RETENTION_DAYS" ]; then
  CIDR_OVERRIDES+=("FlowLogRetentionDays=$FLOW_LOG_RETENTION_DAYS")
fi
if [ -n "$FLOW_LOG_GROUP_NAME" ]; then
  CIDR_OVERRIDES+=("FlowLogGroupName=$FLOW_LOG_GROUP_NAME")
fi
# Passed only when set, like the flow-log parameters above, so a re-run that does not mention it
# keeps the stack's. Passing an empty string instead would WIDEN a stack that had been narrowed
# per organization, silently, on any later deploy.sh run that forgot the variable.
if [ -n "$ARTIFACT_STORAGE_BUCKET_PREFIX" ]; then
  CIDR_OVERRIDES+=("ArtifactStorageBucketPrefix=$ARTIFACT_STORAGE_BUCKET_PREFIX")
fi

# More governed subnets, one per namespace that runs its own gateway: a gateway steers a whole
# subnet, and a subnet belongs to one namespace. The template has six slots, and each pair fills the
# next one in order, so a pair's POSITION is its slot. Changing which CIDR a slot holds replaces that
# subnet, so add new pairs at the end, and remove one by leaving its place empty
# (team-a=10.60.208.0/20,,team-c=10.60.176.0/20) rather than closing the gap.
#
# Like the CIDR overrides above, the slots are passed only when ADDITIONAL_GOVERNED_SUBNETS holds
# something: what you set, or the default three of a new network. So a run that does not mention them
# on a stack with a network keeps what the stack has. When they are passed, all six are, so the list
# is the whole set. "none" empties every slot, which deletes those subnets.
if [ -n "$ADDITIONAL_GOVERNED_SUBNETS" ]; then
  GOVERNED_REST=""
  if [ "$ADDITIONAL_GOVERNED_SUBNETS" != "none" ]; then
    GOVERNED_REST="${ADDITIONAL_GOVERNED_SUBNETS},"
  fi
  SEEN_LABELS=","
  for slot in 1 2 3 4 5 6; do
    pair="${GOVERNED_REST%%,*}"
    GOVERNED_REST="${GOVERNED_REST#*,}"
    label=""
    cidr=""
    if [ -n "$pair" ]; then
      label="${pair%%=*}"
      cidr="${pair#*=}"
      if ! printf '%s' "$label" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$' ||
        ! printf '%s' "$cidr" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$'; then
        echo "ADDITIONAL_GOVERNED_SUBNETS entry '$pair' is not label=cidr, with a label of lowercase letters, digits and hyphens, e.g. team-a=10.60.208.0/20" >&2
        exit 1
      fi
      case "$SEEN_LABELS" in
        *",$label,"*) echo "ADDITIONAL_GOVERNED_SUBNETS names the label '$label' twice" >&2; exit 1 ;;
      esac
      SEEN_LABELS="${SEEN_LABELS}${label},"
    fi
    CIDR_OVERRIDES+=("AdditionalGovernedSubnet${slot}Label=$label" "AdditionalGovernedSubnet${slot}Cidr=$cidr")
  done
  if [ -n "${GOVERNED_REST//,/}" ]; then
    echo "ADDITIONAL_GOVERNED_SUBNETS names more than six subnets; the template has six slots" >&2
    exit 1
  fi
fi

RENDERED="$(mktemp)"
trap 'rm -f "$RENDERED"' EXIT
sed "s|__OIDC_PROVIDER__|${OIDC_PROVIDER}|g" "${SCRIPT_DIR}/ringleader-onboarding.yaml" > "$RENDERED"

aws cloudformation deploy \
  --region "$REGION" \
  --stack-name "$STACK_NAME" \
  --template-file "$RENDERED" \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    IssuerUrl="$ISSUER" \
    Audience="$AUDIENCE" \
    Subject="$SUBJECT" \
    Thumbprint="$THUMBPRINT" \
    RoleName="$ROLE_NAME" \
    AllowedRegion="$ALLOWED_REGION" \
    CreateNetwork="$CREATE_NETWORK" \
    SshSourceCidr="$SSH_SOURCE_CIDR" \
    SecondarySshSourceCidr="$SECONDARY_SSH_SOURCE_CIDR" \
    EnableEgressControl="$EGRESS_CONTROL" \
    EnableWorkstationIdentities="$WORKSTATION_IDENTITIES" \
    WorkstationIdentityPath="$WORKSTATION_IDENTITY_PATH" \
    EnableArtifactStorage="$ARTIFACT_STORAGE" \
    ArtifactStorageBucket="$ARTIFACT_STORAGE_BUCKET" \
    EgressVpcId="$EGRESS_VPC_ID" \
    CreateNatGateway="$CREATE_NAT_GATEWAY" \
    CreateGatewaySubnet="$CREATE_GATEWAY_SUBNET" \
    CreateGovernedSubnet="$CREATE_GOVERNED_SUBNET" \
    ${CIDR_OVERRIDES[@]+"${CIDR_OVERRIDES[@]}"} \
    `# RegionIndex has no default in the template, so it must always be passed -- an empty` \
    `# value is refused by its AllowedValues. The guard above has already insisted on a real` \
    `# one unless there is no landing pad to allocate, or VPC_CIDR overrides the derivation;` \
    `# on those paths the index is inert, so 0 here is not a guess.` \
    RegionIndex="${REGION_INDEX:-0}"

# Empty the default security group of the stack's VPC. Every rule is removed by its id, so the
# step is the same whether the group holds the rules AWS created or ones added since. A run that
# finds no rule changes nothing.
if [ "$RESTRICT_DEFAULT_SECURITY_GROUP" = "true" ]; then
  VPC_ID="$(aws cloudformation describe-stacks --region "$REGION" --stack-name "$STACK_NAME" \
    --query "Stacks[0].Outputs[?OutputKey=='VpcId'].OutputValue" --output text)"
  if ! printf '%s' "$VPC_ID" | grep -Eq '^vpc-[0-9a-f]+$'; then
    echo "stack ${STACK_NAME} deployed, but it has no VpcId output, so the default security group was not emptied. Check that the stack was deployed with CREATE_NETWORK=true." >&2
    exit 1
  fi
  DEFAULT_GROUP_ID="$(aws ec2 describe-security-groups --region "$REGION" \
    --filters "Name=vpc-id,Values=${VPC_ID}" "Name=group-name,Values=default" \
    --query 'SecurityGroups[0].GroupId' --output text)"
  if ! printf '%s' "$DEFAULT_GROUP_ID" | grep -Eq '^sg-[0-9a-f]+$'; then
    echo "stack ${STACK_NAME} deployed, but ${VPC_ID} has no security group named default in ${REGION}, so no rule was removed." >&2
    exit 1
  fi
  INBOUND_RULE_IDS="$(aws ec2 describe-security-group-rules --region "$REGION" \
    --filters "Name=group-id,Values=${DEFAULT_GROUP_ID}" \
    --query 'SecurityGroupRules[?IsEgress==`false`].SecurityGroupRuleId' --output text)"
  OUTBOUND_RULE_IDS="$(aws ec2 describe-security-group-rules --region "$REGION" \
    --filters "Name=group-id,Values=${DEFAULT_GROUP_ID}" \
    --query 'SecurityGroupRules[?IsEgress==`true`].SecurityGroupRuleId' --output text)"
  # The two lists are unquoted on purpose: each rule id is one argument.
  if [ -n "$INBOUND_RULE_IDS" ]; then
    # shellcheck disable=SC2086
    aws ec2 revoke-security-group-ingress --region "$REGION" --group-id "$DEFAULT_GROUP_ID" \
      --security-group-rule-ids $INBOUND_RULE_IDS > /dev/null
  fi
  if [ -n "$OUTBOUND_RULE_IDS" ]; then
    # shellcheck disable=SC2086
    aws ec2 revoke-security-group-egress --region "$REGION" --group-id "$DEFAULT_GROUP_ID" \
      --security-group-rule-ids $OUTBOUND_RULE_IDS > /dev/null
  fi
  echo ">> default security group ${DEFAULT_GROUP_ID} of ${VPC_ID} holds no rules"
fi

echo
echo "================ hand these back to Ringleader ================"
aws cloudformation describe-stacks --region "$REGION" --stack-name "$STACK_NAME" \
  --query 'Stacks[0].Outputs' --output table
echo "=============================================================="

# Create EC2's service-linked role for spot instances, unless the account has it. This comes last, so
# a failure here leaves nothing else undone. Only NoSuchEntity means the role is missing: any other
# failed lookup stops the run with the error AWS gave. --region picks the AWS partition.
if [ "$CREATE_SPOT_SERVICE_LINKED_ROLE" = "true" ]; then
  if LOOKUP="$(aws iam get-role --region "$REGION" --role-name AWSServiceRoleForEC2Spot 2>&1)"; then
    echo ">> AWSServiceRoleForEC2Spot already exists in this account"
  elif [[ "$LOOKUP" == *NoSuchEntity* ]]; then
    aws iam create-service-linked-role --region "$REGION" --aws-service-name spot.amazonaws.com > /dev/null
    echo ">> created AWSServiceRoleForEC2Spot"
  else
    echo "stack ${STACK_NAME} deployed, but looking up AWSServiceRoleForEC2Spot failed, so it was not created: ${LOOKUP}" >&2
    exit 1
  fi
fi
