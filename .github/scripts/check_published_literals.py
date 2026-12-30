#!/usr/bin/env python3
"""Fail the build if a landing pad stops naming a literal Ringleader actually sets.

Some strings in this repository are not settings. They are one half of a contract whose other
half is compiled into Ringleader, and the two halves are written in DIFFERENT REPOSITORIES that
are released independently. A landing pad names the value; Ringleader sets it on the machine.

The failure mode when they drift is the worst kind: **everything reports healthy and nothing
works.** A firewall rule admitting `ringleader-egress-gatway` is a valid rule. `terraform
validate` passes, `bash -n` passes, the rule appears in the console, Ringleader creates the
gateway VM, writes the steering route, and reports the gateway healthy -- because every object
it checks is exactly as it wrote it. Every packet a governed workstation sends is then dropped
at the gateway's own NIC. Nothing anywhere reports it.

And the drift CANNOT BE REPAIRED BY US. A landing pad is applied once, in the customer's own
cloud account, by the customer. We do not hold credentials there and cannot re-apply it. So a
value that has shipped is permanent in a way an internal constant never is: renaming it here
does not fix the customers who already applied the old one, it breaks them.

Three classes of literal, judged differently:

  * **Ringleader-set** -- Ringleader puts this value on the machine or dials this port, and the
    landing pad must admit exactly it. There is a second guard at the other end, in the
    ringleader repository, pinning the same string (`TestTheGatewayTagIsThePublishedLiteral`);
    together they mean a rename fails a test in whichever repo does the renaming, with the other
    end named in the message. Neither side may READ the other's file: agreeing by construction
    would prove nothing about the landing pads customers have ALREADY applied.
  * **Cross-path default** -- a tag the CUSTOMER puts on their own workstations, so the value is
    theirs to choose and Ringleader never sets it. What must not differ is the DEFAULT the two
    supported GCP paths ship, because a customer who follows the Terraform README and a customer
    who runs the shell script would otherwise get landing pads that are not the same landing pad.
    Renaming one of these is legitimate: rename it in every site below AND in this table, in one
    change.
  * **Network name** -- a name a landing pad gives the network, its subnets and its security groups.
    Ringleader finds the onboarded network by these names, in accounts that already carry them, so
    `check_network_names` pins each one at the resource that applies it.

Read as TEXT rather than executed, and every reader fails LOUDLY when its anchor is gone --
the same standing rules as `check_trust_pins.py`, whose HCL, YAML and shell readers this reuses
rather than growing a second copy of. The shell reader is that file's CLOSED GRAMMAR, so a
`GATEWAY_TAG` rebound by a `read`, a `printf -v` or an `eval` is refused here too.

Pinning a value nothing applies proves nothing, so each Ringleader-set literal is also checked
for its WIRING: the firewall rule that admits the tag must be the rule that names it.

Run it:   python3 .github/scripts/check_published_literals.py
Test it:  python3 -m unittest discover -s .github/scripts -t .github/scripts -v
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from check_trust_pins import (
    GuardError,
    brace_block,
    gcloud_flag_values,
    hcl_attr,
    hcl_locals,
    hcl_resources,
    hcl_sub_block,
    shell_assignments,
    shell_commands,
    strip_hcl_comments,
    strip_shell_comments,
    strip_yaml_comments,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

GCP_TF = "gcp/terraform/main.tf"
GCP_VARS = "gcp/terraform/variables.tf"
AWS_VARS = "aws/terraform/variables.tf"
GCP_SH = "gcp/gcloud/network-landing-pad.sh"
GCP_ONBOARD_SH = "gcp/gcloud/onboard.sh"
AWS_TF = "aws/terraform/main.tf"
AWS_CFN = "aws/cloudformation/ringleader-onboarding.yaml"
AZURE_TF = "azure/terraform/main.tf"
AZURE_ARM = "azure/arm/azuredeploy-network.json"
AZURE_VARS = "azure/terraform/variables.tf"
AZURE_SH = "azure/arm/deploy.sh"
AWS_SH = "aws/cloudformation/deploy.sh"


# --------------------------------------------------------------------------------------
# Readers -- one per shape, each loud when its anchor is gone
# --------------------------------------------------------------------------------------


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def hcl_local(name: str):
    """The value of `<name> = ...` in a `locals` block, unquoted."""

    def read(source: str, path: str) -> str:
        locals_ = hcl_locals(strip_hcl_comments(source))
        if name not in locals_:
            raise GuardError(
                f"{path}: no `{name}` in any `locals` block.\n\n"
                "  It was renamed, moved out of `locals`, or spread over several lines. Any of the\n"
                "  three leaves this guard reading nothing, and a landing pad's literal unchecked."
            )
        return _unquote(locals_[name])

    return read


def hcl_variable_default(name: str):
    """The `default` of `variable "<name>" { ... }`, unquoted."""

    def read(source: str, path: str) -> str:
        src = strip_hcl_comments(source)
        m = re.search(r'variable\s+"' + re.escape(name) + r'"\s*\{', src)
        if m is None:
            raise GuardError(
                f"{path}: no `variable \"{name}\"` block.\n\n"
                "  If the variable was renamed, rename it in the shell path too and update this guard --\n"
                "  do not leave the guard reading nothing while the two GCP paths drift apart."
            )
        body = brace_block(src[m.end() - 1 :], f"variable {name}")
        default = hcl_attr(body, "default")
        if default is None:
            raise GuardError(
                f"{path}: `variable \"{name}\"` has no `default`.\n\n"
                "  The default is the whole point of the comparison: it is what a customer who sets\n"
                "  nothing gets, and it is what has to match the shell path's default."
            )
        return _unquote(default)

    return read


SH_DEFAULT_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*):-(.*)\}$")


def shell_literal(name: str):
    """A shell variable bound to a BARE literal -- no `${NAME:-...}` override.

    A Ringleader-set value must not be a knob. `GATEWAY_TAG="${GATEWAY_TAG:-...}"` reads as
    helpful flexibility and is the outage in one line: an operator who exports the variable gets a
    firewall rule admitting a tag no gateway wears, and every check either side of it still passes.
    """

    def read(source: str, path: str) -> str:
        value = _one_shell_assignment(source, path, name)
        if SH_DEFAULT_RE.match(value):
            raise GuardError(
                f"{path}: `{name}` is `{value}`, an environment override.\n\n"
                "  This value is not the operator's to choose -- Ringleader sets it on the machine, and\n"
                "  the rule below has to admit exactly it. An override turns a silent, total outage into\n"
                "  something an exported variable can cause. Bind it to the literal."
            )
        return value

    return read


def shell_default(name: str):
    """The default of `NAME="${NAME:-default}"` -- a value the customer may override."""

    def read(source: str, path: str) -> str:
        value = _one_shell_assignment(source, path, name)
        m = SH_DEFAULT_RE.match(value)
        if m is None:
            raise GuardError(
                f"{path}: `{name}` is `{value}`, not the `${{{name}:-<default>}}` shape this guard reads.\n\n"
                "  The default is what has to match the Terraform variable's. Written another way it is\n"
                "  still a default, but this guard can no longer tell what it is -- and will not assume."
            )
        if m.group(1) != name:
            raise GuardError(
                f"{path}: `{name}` defaults through `${{{m.group(1)}:-...}}`, a different variable."
            )
        return m.group(2)

    return read


def hcl_local_port_set(name: str):
    """A `locals` list of port specs, normalised to one comma-separated string.

    Compared as ONE value rather than as a list, because the two GCP paths spell the same set in
    two different languages -- an HCL list here, gcloud's `--rules` there -- and the property is
    that they OPEN THE SAME PORTS, not that they are written alike.
    """

    def read(source: str, path: str) -> str:
        locals_ = hcl_locals(strip_hcl_comments(source))
        if name not in locals_:
            raise GuardError(
                f"{path}: no `{name}` in any `locals` block.\n\n"
                "  It was renamed, moved out of `locals`, or spread over several lines. Any of the\n"
                "  three leaves this guard reading nothing while the port set it pins can drift."
            )
        expr = locals_[name].strip()
        if not (expr.startswith("[") and expr.endswith("]")):
            raise GuardError(
                f"{path}: `{name}` is `{expr}`, not a `[...]` list this guard can read.\n\n"
                "  A computed port set is one this guard cannot compare against the shell path's,\n"
                "  and an uncompared port set is how one route silently opens something the other\n"
                "  does not."
            )
        return ",".join(_unquote(part) for part in expr[1:-1].split(",") if part.strip())

    return read


def shell_gcloud_rules(name: str):
    """A shell variable bound to a bare `--rules` value, normalised to the same port string.

    Every entry must be `tcp:<ports>`. A `udp:` or bare-protocol entry admits something the
    Terraform path does not, and would compare equal if the protocol were simply stripped without
    being checked -- so it is refused rather than normalised away.
    """

    def read(source: str, path: str) -> str:
        value = _one_shell_assignment(source, path, name)
        if SH_DEFAULT_RE.match(value):
            raise GuardError(
                f"{path}: `{name}` is `{value}`, an environment override.\n\n"
                "  The port set is not the operator's to choose: Ringleader listens on these ports and\n"
                "  a rule opening others reads correctly in the console and admits nothing. Bind it to\n"
                "  the literal."
            )
        ports = []
        for entry in value.split(","):
            entry = entry.strip()
            if not entry.startswith("tcp:") or len(entry) == 4:
                raise GuardError(
                    f"{path}: `{name}` contains `{entry}`, which is not a `tcp:<ports>` rule.\n\n"
                    "  The management admission is TCP only, and the Terraform path can express nothing\n"
                    "  else. An entry of another shape means the two routes no longer grant the same\n"
                    "  thing -- and this guard will not guess which one is right."
                )
            ports.append(entry[4:])
        return ",".join(ports)

    return read


def shell_mirror_default(name: str):
    """The default of `NAME="${NAME:-...}"` in a file where a `none` sentinel may also close it.

    Two assignments to this name are legitimate and only two: the one that supplies the default,
    and the one that turns the documented `none` into emptiness. `shell_default` demands exactly
    one, which is right for a name nothing else touches and wrong for this idiom -- so the shape
    is read out rather than the count. What is refused is a second assignment carrying a VALUE: an
    operator who ran the script would then get a rule built from something this guard never saw.
    """

    def read(source: str, path: str) -> str:
        src = strip_shell_comments(source)
        values = [_unquote(v) for n, v in shell_assignments(src, path, GUARDED_SHELL_VARS) if n == name]
        defaults = [v for v in values if SH_DEFAULT_RE.match(v)]
        rest = [v for v in values if not SH_DEFAULT_RE.match(v)]
        if len(defaults) != 1:
            raise GuardError(
                f"{path}: found {len(defaults)} `${{{name}:-<default>}}` assignments to `{name}`,\n"
                "  expected exactly 1. None means it was renamed or rewritten and this guard is\n"
                "  reading nothing; two means the second one is what the customer actually gets."
            )
        if rest != [] and rest != [""]:
            raise GuardError(
                f"{path}: `{name}` is also assigned {rest}, which is not the `none` normalisation.\n\n"
                "  The only other statement this name may carry is the one emptying it when the\n"
                "  operator asked for `none`. An assignment carrying a VALUE means the rule is built\n"
                "  from something other than the default read here, and both read right in isolation."
            )
        m = SH_DEFAULT_RE.match(defaults[0])
        if m.group(1) != name:
            raise GuardError(
                f"{path}: `{name}` defaults through `${{{m.group(1)}:-...}}`, a different variable."
            )
        return m.group(2)

    return read


# The names this guard reads out of a shell script, handed to `check_trust_pins`' closed grammar
# so a statement binding one of them any other way -- `read`, `printf -v`, `eval`, a `for`
# variable -- is refused. That reader protects the names it is GIVEN; passing the trust guard's
# set would leave `printf -v GATEWAY_TAG ...` classified as an ordinary command, and this guard
# would then report the assignment it can see while the script runs with another value.
GUARDED_SHELL_VARS = frozenset({
    "GATEWAY_TAG", "SSH_TAG", "SECONDARY_SSH_TAG", "SECONDARY_SSH_PORT",
    "MANAGED_BUCKET_PREFIX", "GATEWAY_MANAGEMENT_RULES", "GATEWAY_MANAGEMENT_SOURCE_CIDR",
    # Its VALUE is the operator's, so nothing below pins it -- but WHO it admits to the gateway
    # appliance is the whole of the opt-in, and the closed grammar protects only the names it is
    # given. Left out, `for GATEWAY_MANAGEMENT_RANGES in 0.0.0.0/0; do true; done` (a loop variable
    # outlives its loop in bash) would rebind it and every later reader would still see the empty
    # default it was declared with.
    "GATEWAY_MANAGEMENT_RANGES",
    # Both build a NAME the pads are pinned to, and the closed grammar protects only the names it
    # is given. Left out, `printf -v NAME_PREFIX %s rl` -- or a loop variable, which outlives its
    # loop in bash -- rebinds it after the pinned assignment, and every one of the eleven names the
    # gcloud landing pad creates moves while the Terraform route still ships `ringleader`. Same for
    # the artifact bound, where a rebind to empty silently widens it back to every ringleader-*
    # bucket in the project.
    "NAME_PREFIX", "ARTIFACT_STORAGE_BUCKET_PREFIX",
    # The six names NAME_PREFIX builds. Each is read at a `gcloud` call far from its
    # declaration, so a rebind between the two is invisible at both ends.
    "VPC", "SUBNET", "GATEWAY_SUBNET", "GOVERNED_SUBNET", "ROUTER", "NAT",
})


def _one_shell_assignment(source: str, path: str, name: str) -> str:
    """The single assignment to `name`, having held every other statement to the closed grammar."""
    src = strip_shell_comments(source)
    found = [v for n, v in shell_assignments(src, path, GUARDED_SHELL_VARS) if n == name]
    if len(found) != 1:
        raise GuardError(
            f"{path}: found {len(found)} assignments to `{name}`, expected exactly 1.\n\n"
            "  None means it was renamed and this guard is reading nothing. Two means the second one\n"
            "  wins at runtime while a reader sees the first -- which is how a landing pad ships\n"
            "  admitting a value nobody intended."
        )
    return _unquote(found[0])


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def yaml_siblings(source: str, path: str, anchor: str, key: str) -> list[str]:
    """Every `<key>:` value sharing a mapping with a line reading exactly `<anchor>`.

    Walks by indent rather than parsing: the template carries CloudFormation's `!Ref` / `!If`
    short tags, which PyYAML will not load without constructors registered for each.
    """
    lines = [line for line in strip_yaml_comments(source).split("\n") if line.strip()]
    hits = [i for i, line in enumerate(lines) if line.strip() == anchor]
    if not hits:
        raise GuardError(
            f"{path}: no line reading `{anchor}`.\n\n"
            "  That is how this guard finds the rule to judge. If the rule moved or was rewritten,\n"
            "  move this guard with it -- do not leave it scanning nothing."
        )
    out = []
    for hit in hits:
        depth = _indent(lines[hit])
        # The mapping's own keys are the contiguous run at this exact indent, in both directions.
        # A shallower line, or one opening a new sequence entry, ends the run.
        rows = [lines[hit]]
        for step in (-1, 1):
            i = hit + step
            while 0 <= i < len(lines) and _indent(lines[i]) >= depth:
                if _indent(lines[i]) == depth:
                    if lines[i].lstrip().startswith("-"):
                        break
                    rows.append(lines[i])
                i += step
        for row in rows:
            if row.strip().startswith(f"{key}:"):
                out.append(row.strip()[len(key) + 1 :].strip())
    if not out:
        raise GuardError(
            f"{path}: the rule at `{anchor}` carries no `{key}`.\n\n"
            "  Either the rule was restructured or the key was renamed. Both leave the port this\n"
            "  landing pad opens unchecked against the port Ringleader dials."
        )
    return out


def cfn_secondary_ssh_ports(source: str, path: str) -> str:
    """Every FromPort/ToPort on an ingress rule scoped to `SecondarySshSourceCidr`.

    Anchored on the parameter reference rather than on the port number: a guard that looked for
    `2222` would find the number it was hoping for and prove nothing about which rule carries it.
    """
    values = []
    for key in ("FromPort", "ToPort"):
        values += yaml_siblings(source, path, "CidrIp: !Ref SecondarySshSourceCidr", key)
    distinct = sorted(set(values))
    if len(distinct) != 1:
        raise GuardError(
            f"{path}: the secondary-SSH ingress rules open {distinct}, which is not one port.\n\n"
            "  The template has two security groups carrying the same pair of rules. They must open\n"
            "  the same port as each other and as Ringleader dials, or a workstation is reachable\n"
            "  through one group and not the other depending on which it was given."
        )
    return distinct[0]


def cfn_managed_bucket_prefix(source: str, path: str) -> str:
    """The bucket-name prefix every artifact-storage ARN in the template is bounded to.

    Anchored on the ARN shape rather than on a statement name, because the prefix is the whole
    bound: an ARN pattern is all that stops the grant from reaching a bucket the customer already
    has. Every occurrence must agree -- a bucket-level statement bounded to one prefix and an
    object-level statement bounded to another is a policy that lints clean and grants a shape
    nobody intended.
    """
    # The optional `${...}` after the literal is the per-organization narrowing
    # (ArtifactStorageBucketPrefix). It is captured separately and checked for agreement below, so
    # this reader keeps returning the PINNED literal alone while the narrowing cannot drift between
    # statements. The named width's `${ArtifactStorageBucket}` ARNs do not match: they carry no `*`
    # after the reference, and the object-level one has a `/` in the way.
    found = re.findall(
        r"arn:\$\{AWS::Partition\}:s3:::([A-Za-z0-9.\-]*)(\$\{[A-Za-z0-9:]+\})?\*",
        strip_yaml_comments(source),
    )
    if not found:
        raise GuardError(
            f"{path}: no `arn:${{AWS::Partition}}:s3:::<prefix>*` resource anywhere.\n\n"
            "  That pattern is the artifact-storage grant's only bound. If the statements were\n"
            "  restructured, move this guard with them -- an unread bound is an unchecked one."
        )
    distinct = sorted({literal for literal, _ in found})
    if len(distinct) != 1:
        raise GuardError(
            f"{path}: the artifact-storage statements are bounded to {distinct}, which is not one\n"
            "  prefix. The bucket-level and object-level statements must name the same one, or the\n"
            "  grant reaches objects in buckets it cannot see and vice versa."
        )
    narrowings = sorted({ref or "" for _, ref in found})
    if len(narrowings) != 1:
        raise GuardError(
            f"{path}: the artifact-storage statements append {narrowings} after that prefix, which is\n"
            "  not one narrowing. A bucket-level statement narrowed per organization beside an\n"
            "  object-level one that is not grants objects in buckets the grant cannot see, and the\n"
            "  wider of the two is what the customer actually applied."
        )
    return distinct[0]


ARM_SECURITY_RULE = "Microsoft.Network/networkSecurityGroups/securityRules"
ARM_SECONDARY_SSH_RULE = "[concat(variables('nsgName'), '/AllowRingleaderSecondarySSHInbound')]"
ARM_MANAGEMENT_RULE = "[concat(variables('gatewayNsgName'), '/allow-management-inbound')]"


def arm_child_rule(doc: dict, path: str, name: str, what: str) -> dict:
    """The properties of one security rule the ARM template deploys as a CHILD resource.

    Every rule in that template is a child resource rather than an entry in a group's
    `securityRules` list, because deploying the list sets the WHOLE list and would delete the rule
    Ringleader writes in the same group. So this reads the resources, not the variables.
    """
    rules = [
        r for r in doc.get("resources", [])
        if r.get("type") == ARM_SECURITY_RULE and r.get("name") == name
    ]
    if len(rules) != 1:
        raise GuardError(
            f"{path}: found {len(rules)} `{ARM_SECURITY_RULE}` resources named `{name}`, expected 1.\n\n"
            f"  That is {what}. If it was renamed, or folded back into a group's `securityRules` list,\n"
            "  move this guard with it -- and know that a `securityRules` list deletes the rule\n"
            "  Ringleader writes in the same group on every re-run."
        )
    return rules[0].get("properties", {})


def arm_secondary_ssh_port(source: str, path: str) -> str:
    """The `destinationPortRange` of the ARM template's secondary-SSH security rule."""
    props = arm_child_rule(json.loads(source), path, ARM_SECONDARY_SSH_RULE, "the secondary-SSH rule")
    port = props.get("destinationPortRange")
    if not isinstance(port, str):
        raise GuardError(f"{path}: the secondary-SSH rule opens {port!r}, which is not one port.")
    return port


def arm_gateway_management_ports(source: str, path: str) -> str:
    """The port set of the ARM template's gateway-management rule, normalised like the HCL list.

    The rule must be TCP and spell its ports ONCE, as `destinationPortRanges`. ARM accepts a
    singular `destinationPortRange` beside the list, and a second spelling is a port set this guard
    would not compare -- so it is refused rather than read.
    """
    props = arm_child_rule(json.loads(source), path, ARM_MANAGEMENT_RULE, "the gateway-management rule")
    if props.get("protocol") != "Tcp":
        raise GuardError(
            f"{path}: the gateway-management rule admits protocol `{props.get('protocol')}`, not `Tcp`.\n\n"
            "  The Terraform module and the gcp routes admit TCP alone, so this route would grant\n"
            "  something the others do not, on a pad nobody can narrow again once it is applied."
        )
    if "destinationPortRange" in props:
        raise GuardError(
            f"{path}: the gateway-management rule sets `destinationPortRange` as well as\n"
            "  `destinationPortRanges`. That is a second spelling of the port set, free to drift from\n"
            "  the one this guard compares."
        )
    ports = props.get("destinationPortRanges")
    if not isinstance(ports, list) or not all(isinstance(x, str) for x in ports):
        raise GuardError(f"{path}: the gateway-management rule has no `destinationPortRanges` list.")
    return ",".join(ports)


def _block_pairs(pairs: list[tuple[str, str]], path: str, name: str) -> str:
    if not pairs:
        raise GuardError(
            f"{path}: `{name}` holds no label and sixteenth this guard can read.\n\n"
            "  It decides which governed subnets a new landing pad gets and where. Unread, the two\n"
            "  routes of one cloud are free to put the same name on different ranges."
        )
    return ",".join(f"{label}:{block}" for label, block in pairs)


def hcl_local_blocks(name: str):
    """A one-line `locals` map of label to sixteenth, normalised to `label:sixteenth,...`."""

    def read(source: str, path: str) -> str:
        return _block_pairs(re.findall(r'"([a-z0-9-]+)"\s*=\s*([0-9]+)', hcl_local(name)(source, path)), path, name)

    return read


def shell_blocks(name: str):
    """The same set in a deploy.sh, where it is one quoted literal and the operator cannot override it."""

    def read(source: str, path: str) -> str:
        found = re.findall(r"\b" + re.escape(name) + r"\+?=(.*)", strip_shell_comments(source))
        if len(found) != 1:
            raise GuardError(f"{path}: found {len(found)} assignments to `{name}`, expected exactly 1.")
        return _block_pairs(re.findall(r"([a-z0-9-]+):([0-9]+)", _unquote(found[0])), path, name)

    return read


# --------------------------------------------------------------------------------------
# The literals
# --------------------------------------------------------------------------------------


@dataclass
class Site:
    path: str
    what: str
    read: object


@dataclass
class Literal:
    name: str
    value: str
    # Where the OTHER half of the contract lives, named in the failure message. Empty for a
    # cross-path default, which has no other half -- the sites below are all of it.
    other_half: str
    why: str
    sites: list[Site]


LITERALS = [
    Literal(
        name="the egress gateway's network tag",
        value="ringleader-egress-gateway",
        other_half="`gcegateway.NetworkTag` in the ringleader repository",
        why=(
            "Ringleader tags the egress gateway VM it builds in the customer's project with this\n"
            "  string, and `<prefix>-allow-gateway` is the rule that admits governed workstations to\n"
            "  it. A tag no gateway wears is a rule that admits nobody: the VM runs, the steering\n"
            "  route exists, every object check Ringleader makes passes, and every forwarded packet is\n"
            "  dropped at the gateway's own NIC. It cannot reuse the workstation tag -- the steering\n"
            "  route is scoped by tag, so a gateway wearing one would route its traffic into itself."
        ),
        sites=[
            Site(GCP_TF, "local.gateway_network_tag", hcl_local("gateway_network_tag")),
            Site(GCP_SH, "GATEWAY_TAG", shell_literal("GATEWAY_TAG")),
        ],
    ),
    Literal(
        name="the secondary SSH port",
        value="2222",
        other_half="`capsuleboot.SSHPort` in the ringleader repository",
        why=(
            "A workstation booted from an OCI image runs its own sshd on this port inside the VM,\n"
            "  beside the host's on 22, and `rl shell` dials it for those boxes. A landing pad opening\n"
            "  another port leaves them unreachable -- they boot, they converge, and no session ever\n"
            "  connects. It is deliberately not a parameter on any path: nobody has to know the number."
        ),
        sites=[
            Site(AWS_TF, "local.secondary_ssh_port", hcl_local("secondary_ssh_port")),
            Site(AWS_CFN, "the SecondarySshSourceCidr ingress rules", cfn_secondary_ssh_ports),
            Site(AZURE_TF, "local.secondary_ssh_port", hcl_local("secondary_ssh_port")),
            Site(AZURE_ARM, "the AllowRingleaderSecondarySSHInbound rule", arm_secondary_ssh_port),
            Site(GCP_TF, "local.secondary_ssh_port", hcl_local("secondary_ssh_port")),
            Site(GCP_SH, "SECONDARY_SSH_PORT", shell_literal("SECONDARY_SSH_PORT")),
        ],
    ),
    Literal(
        name="the managed artifact-bucket prefix",
        value="ringleader-",
        other_half="`storagekind.ManagedBucketPrefix` in the ringleader repository",
        why=(
            "Under the MANAGED artifact-storage width Ringleader creates its own buckets, and each\n"
            "  landing pad confines that grant to buckets whose NAME starts with this string -- an IAM\n"
            "  condition on gcp, an ARN pattern on aws. It is the only bound there is, so the two ends\n"
            "  have to agree exactly: a pad admitting a different prefix grants an authority that\n"
            "  matches no bucket Ringleader will ever create, and every bucket create fails with a 403\n"
            "  that looks like a Ringleader bug rather than like a landing pad that needs re-applying.\n"
            "  Azure has no equivalent: its custom role is scoped to the resource group and Azure\n"
            "  offers no name-prefix condition on these control-plane actions."
        ),
        sites=[
            Site(GCP_TF, "local.managed_bucket_prefix", hcl_local("managed_bucket_prefix")),
            Site(GCP_ONBOARD_SH, "MANAGED_BUCKET_PREFIX", shell_literal("MANAGED_BUCKET_PREFIX")),
            Site(AWS_TF, "local.managed_bucket_prefix", hcl_local("managed_bucket_prefix")),
            Site(AWS_CFN, "the artifact-storage statements' bucket ARNs", cfn_managed_bucket_prefix),
        ],
    ),
    Literal(
        name="the egress gateway's inbound management port set",
        value="22,30000-32767",
        other_half="",
        why=(
            "A workstation an egress policy steers stops answering on its own address from outside\n"
            "  its network -- the steering object is a 0.0.0.0/0 route, so it carries the reply to a\n"
            "  connection the box never opened. The repair is to terminate the management connection\n"
            "  AT the gateway. By default Ringleader writes its own rule admitting that, and on two\n"
            "  clouds the landing pad adds one beside it: a VPC rule in the customer's project on gcp,\n"
            "  and a rule in the gateway SUBNET's NSG on azure. The pad's rule admits the customer's\n"
            "  ranges to the appliance's sshd, and to the forwarded ports where Ringleader cannot write\n"
            "  its own rule. This is the port set those rules open, and every route on both clouds must\n"
            "  open the SAME one: customers who took different routes would otherwise get landing pads\n"
            "  on which different halves of the feature work.\n\n"
            "  It is an ENVELOPE rather than one port, deliberately. The two shapes that can carry\n"
            "  management through a gateway need different halves of it -- an SSH jump host on the\n"
            "  appliance answers on 22, a per-box forward needs one high port per governed box --\n"
            "  and a landing pad is applied ONCE, by the customer, in an account we cannot re-enter.\n"
            "  Narrowing this later does not narrow the pads already applied; widening it is a\n"
            "  re-apply asked of every customer. Where Ringleader cannot write its own rule, it\n"
            "  allocates forwarded ports inside this envelope. Changing this value is a decision about\n"
            "  every pad already applied, not about the next one."
        ),
        sites=[
            Site(GCP_TF, "local.gateway_management_ports", hcl_local_port_set("gateway_management_ports")),
            Site(GCP_SH, "GATEWAY_MANAGEMENT_RULES", shell_gcloud_rules("GATEWAY_MANAGEMENT_RULES")),
            Site(AZURE_TF, "local.gateway_management_ports", hcl_local_port_set("gateway_management_ports")),
            Site(AZURE_ARM, "the allow-management-inbound rule", arm_gateway_management_ports),
        ],
    ),
    Literal(
        name="the default additional governed subnets, as label:sixteenth of the network",
        value="2:8,3:9,4:10",
        other_half="",
        why=(
            "A landing pad that names no additional governed subnets gets these three. The label is\n"
            "  half of a subnet's name and the sixteenth is its range, and neither can change on a\n"
            "  subnet that is applied: Terraform would replace it, with whatever is in it. The two\n"
            "  routes of each cloud must also agree, or the same name is a different range by route."
        ),
        sites=[
            Site(AWS_TF, "local.default_governed_blocks", hcl_local_blocks("default_governed_blocks")),
            Site(AWS_SH, "DEFAULT_GOVERNED_BLOCKS", shell_blocks("DEFAULT_GOVERNED_BLOCKS")),
            Site(AZURE_TF, "local.default_governed_blocks", hcl_local_blocks("default_governed_blocks")),
            Site(AZURE_SH, "DEFAULT_GOVERNED_BLOCKS", shell_blocks("DEFAULT_GOVERNED_BLOCKS")),
        ],
    ),
    Literal(
        name="the workstation network tag's default",
        value="ringleader-workstation",
        other_half="",
        why=(
            "The customer puts this tag on their own workstations\n"
            "  (`providerConfig.gcp.networkTags`), so the value is theirs and Ringleader never sets it.\n"
            "  What must not differ is the DEFAULT the two supported GCP paths ship: the inbound-SSH\n"
            "  rule targets it, so a customer who followed the Terraform README and a customer who ran\n"
            "  the script would otherwise need different tags on their boxes to be reachable at all."
        ),
        sites=[
            Site(GCP_VARS, 'variable "workstation_network_tag"', hcl_variable_default("workstation_network_tag")),
            Site(GCP_SH, "SSH_TAG", shell_default("SSH_TAG")),
        ],
    ),
    Literal(
        name="the landing pad's name prefix default",
        value="ringleader",
        other_half="",
        why=(
            "Every project-unique name the optional GCP landing pad creates is built from this --\n"
            "  the VPC, its subnets, the router, the NAT and the five firewall rules -- and it is a\n"
            "  variable so a SECOND Ringleader organization can apply into a project that already\n"
            "  holds one. What must not differ is the DEFAULT the two supported GCP paths ship. Move\n"
            "  one and a customer who followed the Terraform README and a customer who ran the script\n"
            "  get landing pads that are not the same landing pad, under names neither README gives,\n"
            "  and every other check here stays green because each route is internally consistent."
        ),
        sites=[
            Site(GCP_VARS, 'variable "name_prefix"', hcl_variable_default("name_prefix")),
            Site(GCP_SH, "NAME_PREFIX", shell_default("NAME_PREFIX")),
        ],
    ),
    Literal(
        name="the secondary-SSH network tag's default",
        value="ringleader-secondary-ssh",
        other_half="",
        why=(
            "The same shape as the workstation tag: the customer's to choose, but the two GCP paths\n"
            "  must ship the same default or the rule opening the secondary port reaches different\n"
            "  boxes depending on which path was followed."
        ),
        sites=[
            Site(GCP_VARS, 'variable "secondary_ssh_network_tag"', hcl_variable_default("secondary_ssh_network_tag")),
            Site(GCP_SH, "SECONDARY_SSH_TAG", shell_default("SECONDARY_SSH_TAG")),
        ],
    ),
]


# --------------------------------------------------------------------------------------
# Wiring -- the rule that admits the tag must be the rule that names it
# --------------------------------------------------------------------------------------

# Terraform: the firewall resource, the reference its `target_tags` must carry, and why.
TF_TAG_WIRING = [
    ("gateway", "local.gateway_network_tag"),
    ("gateway_management", "local.gateway_network_tag"),
    ("ssh", "var.workstation_network_tag"),
    ("internal", "var.workstation_network_tag"),
    ("secondary_ssh", "var.secondary_ssh_network_tag"),
]

# The shell script: the rule created, by the SUFFIX its name carries after NAME_PREFIX, and the
# variable its `--target-tags` must be.
SH_TAG_WIRING = [
    ("allow-gateway", "GATEWAY_TAG"),
    ("allow-gateway-management", "GATEWAY_TAG"),
    ("allow-ssh", "SSH_TAG"),
    ("allow-internal", "SSH_TAG"),
    ("allow-secondary-ssh", "SECONDARY_SSH_TAG"),
]


def sh_rule_create(suffix: str) -> str:
    r"""The regex matching the `gcloud ... firewall-rules create` for one rule in the shell script.

    It requires the name to be BUILT from NAME_PREFIX rather than written out, which is what lets a
    second organization apply this script into a project that already holds a landing pad -- the
    Terraform module's `name_prefix` covers the same names. Requiring the derived spelling
    is deliberately stricter than matching any name: an edit that hardcodes one back fails here,
    which is the direction that costs a customer their second landing pad.

    The closing quote is part of the pattern, so `allow-gateway` cannot match inside
    `allow-gateway-management`; `(?![\w-])` stays as well, because a suffix that gains a sibling
    later should fail loudly here rather than silently match two rules.
    """
    return (r'\bfirewall-rules\s+create\s+"\$\{NAME_PREFIX\}-'
            + re.escape(suffix) + r'"(?![\w-])')


def check_terraform_wiring(source: str) -> list[str]:
    src = strip_hcl_comments(source)
    by_name = dict(hcl_resources(src, "google_compute_firewall"))
    fails = []
    for name, want in TF_TAG_WIRING:
        if name not in by_name:
            raise GuardError(
                f"{GCP_TF}: no `google_compute_firewall` named `{name}`.\n\n"
                "  A renamed or deleted rule leaves this guard checking a rule customers do not apply.\n"
                "  If the rule really is gone, delete its row from TF_TAG_WIRING deliberately."
            )
        tags = hcl_attr(by_name[name], "target_tags")
        if tags is None or want not in tags:
            fails.append(
                f"{GCP_TF}: `google_compute_firewall.{name}` targets {tags}, not `{want}`.\n\n"
                "  The value checked above is then a value nothing applies. A rule pointed at some other\n"
                "  tag is still a valid rule -- it simply admits nobody, silently, forever."
            )
    return fails


def check_shell_wiring(source: str) -> list[str]:
    """Judge each `gcloud` invocation on ITS OWN flags.

    Never on a tally across the file: `--target-tags "$GATEWAY_TAG"` left behind in a second,
    non-executing fragment would restore a count while the rule that actually runs admits
    something else. A flag has to sit in the invocation to reach gcloud at all.
    """
    src = strip_shell_comments(source)
    fails = []
    for suffix, want in SH_TAG_WIRING:
        rule = "${NAME_PREFIX}-" + suffix
        creates = [c for c in shell_commands(src) if re.search(sh_rule_create(suffix), c)]
        if len(creates) != 1:
            raise GuardError(
                f"{GCP_SH}: found {len(creates)} `firewall-rules create \"{rule}\"` invocations, expected 1.\n\n"
                "  None means the rule was renamed, or its name was hardcoded instead of built from\n"
                "  NAME_PREFIX, and this guard then reads nothing. Two means the second one's flags are\n"
                "  what the customer actually gets."
            )
        values = gcloud_flag_values(creates[0], "target-tags")
        if values != [f"${{{want}}}"] and values != [f"${want}"]:
            fails.append(
                f"{GCP_SH}: `{rule}` targets {values or 'nothing'}, not `${want}`.\n\n"
                "  Writing the tag out again here is not equivalent: it is a second definition of the\n"
                "  value, free to drift from the one checked above while both look right in isolation."
            )
    return fails


# --------------------------------------------------------------------------------------


def check_literal(literal: Literal, sources: dict[str, str]) -> list[str]:
    fails = []
    for site in literal.sites:
        got = site.read(sources[site.path], site.path)
        if got != literal.value:
            other = (
                f"\n\n  The other half of this contract is {literal.other_half}, which cannot see this\n"
                "  file and is pinned separately. A landing pad a customer has already applied does not\n"
                "  change when this repository does."
                if literal.other_half
                else ""
            )
            fails.append(
                f"{site.path}: {site.what} is `{got}`, want `{literal.value}`"
                f" -- {literal.name}.\n\n  {literal.why}{other}"
            )
    return fails


def check_management_port_wiring(sources: dict[str, str]) -> list[str]:
    """The inbound-management rule must open the port set pinned above, by REFERENCE.

    The same rule as the tag wiring: a pinned value the rule does not name is a value nothing
    applies. Written out again at the rule, the set is a second definition free to drift from the
    one checked above while both read correctly in isolation -- and the symptom of that drift is a
    rule that admits nothing it promises while every object Ringleader checks is as it wrote it.
    """
    failures = []

    src = strip_hcl_comments(sources[GCP_TF])
    by_name = dict(hcl_resources(src, "google_compute_firewall"))
    if "gateway_management" not in by_name:
        raise GuardError(
            f"{GCP_TF}: no `google_compute_firewall` named `gateway_management`.\n\n"
            "  That is the rule admitting management traffic to the egress gateway, and the port set\n"
            "  pinned above is what it opens. If it really was removed, remove its row from\n"
            "  TF_TAG_WIRING and its Literal deliberately -- and know that no customer who has already\n"
            "  applied this pad loses the rule when you do."
        )
    body = by_name["gateway_management"]

    # ONE `allow` block, counted before anything is read out of it. `hcl_sub_block` returns the
    # FIRST match, so a second block is invisible to every check below -- and a second block is a
    # second grant: `allow { protocol = "udp" }` appended here hands the operator's CIDRs
    # unrestricted UDP to the appliance while the port set above still reads exactly right.
    # A `dynamic` block is a second grant this reader cannot count: `dynamic "allow" { content {
    # protocol = "udp" } }` is valid, `terraform validate`-clean HCL that expands at plan time into
    # an allow block no text scan sees. There is no legitimate use for one in a rule whose whole
    # content is pinned, so the shape is refused rather than parsed.
    for kind in re.findall(r'^[ \t]*dynamic[ \t]+"([A-Za-z_]+)"', body, re.M):
        failures.append(
            f"{GCP_TF}: `google_compute_firewall.gateway_management` builds its `{kind}` blocks with a\n"
            "  `dynamic` block. What it expands to is decided at plan time, so nothing here can say\n"
            "  what this rule admits -- and the pinned port set below would go on reading exactly\n"
            "  right beside a second grant nobody judged. Write the block out."
        )

    allows = re.findall(r"^[ \t]*allow[ \t]*\{", body, re.M)
    if len(allows) != 1:
        failures.append(
            f"{GCP_TF}: `google_compute_firewall.gateway_management` has {len(allows)} `allow` blocks,\n"
            "  expected exactly 1. The pin above reads the first one only, so a second grants a\n"
            "  protocol or a port range nothing here judges -- on a landing pad that cannot be\n"
            "  narrowed again once a customer has applied it. This rule admits TCP on the pinned\n"
            "  ports and nothing else."
        )

    allow = hcl_sub_block(body, "allow")
    protocol = None if allow is None else _unquote(hcl_attr(allow, "protocol") or "")
    if protocol != "tcp":
        failures.append(
            f"{GCP_TF}: `google_compute_firewall.gateway_management` admits protocol `{protocol}`,\n"
            "  not `tcp`. The shell path can express nothing else -- its `--rules` entries are pinned\n"
            "  to `tcp:` -- so the two gcp routes would grant different things, and the wider of the\n"
            "  two is the one already applied in a customer's project."
        )
    ports = None if allow is None else hcl_attr(allow, "ports")
    if ports != "local.gateway_management_ports":
        failures.append(
            f"{GCP_TF}: `google_compute_firewall.gateway_management` opens {ports}, not\n"
            "  `local.gateway_management_ports`. The value checked above is then a value nothing\n"
            "  applies, and the two gcp paths are free to open different ports while both look right."
        )

    sh = strip_shell_comments(sources[GCP_SH])
    creates = [c for c in shell_commands(sh) if re.search(sh_rule_create("allow-gateway-management"), c)]
    if len(creates) != 1:
        raise GuardError(
            f"{GCP_SH}: found {len(creates)} `firewall-rules create \"${{NAME_PREFIX}}-allow-gateway-management\"`\n"
            "  invocations, expected 1. None means the rule was renamed, or its name was hardcoded\n"
            "  instead of built from NAME_PREFIX, and this guard then reads nothing; two means the\n"
            "  second one's flags are what the customer actually gets."
        )
    rules = gcloud_flag_values(creates[0], "rules")
    if rules != ["${GATEWAY_MANAGEMENT_RULES}"] and rules != ["$GATEWAY_MANAGEMENT_RULES"]:
        failures.append(
            f"{GCP_SH}: `${{NAME_PREFIX}}-allow-gateway-management` opens {rules or 'nothing'}, not\n"
            "  `$GATEWAY_MANAGEMENT_RULES`. Writing the ports out again here is a second definition of\n"
            "  the value, free to drift from the one checked above while both look right in isolation."
        )
    return failures


def check_management_default_follows_ssh(sources: dict[str, str]) -> list[str]:
    """The inbound-management admission must FOLLOW the inbound-SSH ranges, on every route.

    This is the property that makes the rule land without a second decision: an operator who named
    the CIDRs their engineers connect from keeps reaching the gateway after a policy steers a box.
    It is checked rather than assumed because the two ways of losing it are both one line and both
    read as caution -- an empty default here, or a hardcoded list there -- and either leaves ONE
    route silently unable to reach the gateway while the other can. Four routes carry it: both on
    gcp, and both on azure.

    It does not check WHO is admitted: the ranges are the operator's. What it checks is that no
    route invents an answer of its own, and that none stops following.

    `shell_mirror_default` runs the closed grammar on the way and reads each script's two-statement
    idiom exactly -- one assignment carrying the default, one emptying it for `none`. A third, or a
    second carrying a value, is refused: the rule would then be built from something this guard
    never read.
    """
    failures = []

    for path, name, want in (
        (GCP_SH, "GATEWAY_MANAGEMENT_RANGES", "$SSH_RANGES"),
        (AZURE_SH, "GATEWAY_MANAGEMENT_SOURCE_CIDR", "$SSH_SOURCE_CIDR"),
    ):
        sh_default = shell_mirror_default(name)(sources[path], path)
        if sh_default != want:
            failures.append(
                f"{path}: `{name}` defaults to `{sh_default}`, not `{want}`.\n\n"
                "  Empty, an operator who opened 22 to their engineers loses those boxes the moment a\n"
                "  policy steers one, and gets no rule from the path the Terraform module would have\n"
                "  given them. A hardcoded list is worse: it admits somebody to the egress gateway\n"
                "  appliance that the operator never named. Follow the ranges they already chose."
            )

    for tf, variables in ((GCP_TF, GCP_VARS), (AZURE_TF, AZURE_VARS)):
        failures += terraform_management_mirror(sources, tf, variables)
    return failures


def terraform_management_mirror(sources: dict[str, str], tf: str, variables: str) -> list[str]:
    """One Terraform module's half of the mirror: a `null` default, and the local that gives it meaning."""
    failures = []

    tf_default = hcl_variable_default("gateway_management_source_ranges")(sources[variables], variables)
    if tf_default != "null":
        failures.append(
            f"{variables}: `gateway_management_source_ranges` defaults to `{tf_default}`, not `null`.\n\n"
            "  `null` is what MIRRORS ssh_source_ranges here -- the shape secondary_ssh_source_ranges\n"
            "  already uses. `[]` would be a module that silently stops following, and any other\n"
            "  default is the module choosing who may reach the appliance in the operator's account."
        )

    # ...and the mirror has to be spelled against the variable it claims to follow. A default of
    # `null` whose local resolves to something else is a promise the description makes and the
    # module does not keep.
    mirror = hcl_locals(strip_hcl_comments(sources[tf])).get("gateway_management_ranges")
    if mirror is None:
        raise GuardError(
            f"{tf}: no `gateway_management_ranges` in any `locals` block.\n\n"
            "  That local is where `null` becomes `var.ssh_source_ranges`. Without it the mirror is\n"
            "  unchecked, and a rule that quietly stopped following would read exactly right."
        )
    # BOTH branches, read as the ternary it is. A substring test is not enough: `... == null ?
    # var.ssh_source_ranges : var.ssh_source_ranges` still mentions both names, and an operator's
    # explicit `[]` would no longer close the rule -- the override silently gone while the variable,
    # its default and its description all go on promising it.
    shape = re.match(
        r"^var\.gateway_management_source_ranges\s*==\s*null\s*\?\s*(\S+)\s*:\s*(\S+)$",
        mirror.strip(),
    )
    if shape is None:
        raise GuardError(
            f"{tf}: `local.gateway_management_ranges` is `{mirror}`, which is not the\n"
            "  `var.gateway_management_source_ranges == null ? <mirror> : <override>` shape this guard\n"
            "  reads. Written another way it may still be right, but nothing here can say so -- and an\n"
            "  unread mirror is how one route silently stops following."
        )
    if shape.group(1) != "var.ssh_source_ranges":
        failures.append(
            f"{tf}: `local.gateway_management_ranges` mirrors `{shape.group(1)}`, not\n"
            "  `var.ssh_source_ranges`. The variable's default says unset follows the inbound-SSH\n"
            "  ranges; this is the line that has to make that true, and a `null` resolving anywhere\n"
            "  else is either a rule nobody asked for or a rule that never appears."
        )
    if shape.group(2) != "var.gateway_management_source_ranges":
        failures.append(
            f"{tf}: `local.gateway_management_ranges` resolves a SET value to `{shape.group(2)}`,\n"
            "  not the variable itself. The mirror is only half the contract: the other half is that an\n"
            "  operator who sets it -- to `[]` to close the rule, or to a narrower list -- gets what\n"
            "  they set. This branch is the only thing that keeps that promise."
        )
    return failures


def check_azure_management_wiring(sources: dict[str, str]) -> list[str]:
    """The azure rule must open the pinned ports, to the followed ranges, on the gateway SUBNET's NSG.

    The gcp wiring rule on the other cloud: a pinned value the rule does not name is a value nothing
    applies. Azure evaluates the subnet's NSG before the one on the gateway VM's NIC, so a rule on
    any other group, or opening its ports by a second spelling, admits nothing it promises while
    every object reads as written.
    """
    failures = []

    body = dict(hcl_resources(strip_hcl_comments(sources[AZURE_TF]), "azurerm_network_security_rule")).get(
        "gateway_management"
    )
    if body is None:
        raise GuardError(
            f"{AZURE_TF}: no `azurerm_network_security_rule` named `gateway_management`.\n\n"
            "  That is the rule admitting management traffic through the gateway subnet's NSG, and the\n"
            "  port set pinned above is what it opens. If it really was removed, remove its sites from\n"
            "  the Literal deliberately -- and know that no customer who applied it loses the rule."
        )
    for attr, want in (
        ("destination_port_ranges", "local.gateway_management_ports"),
        ("source_address_prefixes", "local.gateway_management_ranges"),
        ("network_security_group_name", "azurerm_network_security_group.gateway[0].name"),
        ("protocol", "Tcp"),
        ("direction", "Inbound"),
        ("access", "Allow"),
    ):
        got = _unquote(hcl_attr(body, attr) or "")
        if got != want:
            failures.append(
                f"{AZURE_TF}: `azurerm_network_security_rule.gateway_management` sets `{attr}` to `{got}`,\n"
                f"  not `{want}`. The rule then admits something other than the pinned ports, to someone\n"
                "  other than the followed ranges, or on a group Azure does not evaluate for this subnet."
            )
    for single in ("destination_port_range", "source_address_prefix"):
        if hcl_attr(body, single) is not None:
            failures.append(
                f"{AZURE_TF}: `azurerm_network_security_rule.gateway_management` also sets `{single}`, a\n"
                "  second spelling of a value checked above and free to drift from it."
            )

    doc = json.loads(sources[AZURE_ARM])
    prefix = arm_child_rule(doc, AZURE_ARM, ARM_MANAGEMENT_RULE, "the gateway-management rule").get(
        "sourceAddressPrefix"
    )
    if prefix != "[parameters('gatewayManagementSourceCidr')]":
        failures.append(
            f"{AZURE_ARM}: the gateway-management rule admits `{prefix}`, not\n"
            "  `[parameters('gatewayManagementSourceCidr')]`, so it no longer follows what deploy.sh passes."
        )
    failures += _arm_groups_keep_foreign_rules(doc, sources[AZURE_SH])

    sh = strip_shell_comments(sources[AZURE_SH])
    if not re.search(r'\bgatewayManagementSourceCidr="\$GATEWAY_MANAGEMENT_SOURCE_CIDR"', sh):
        failures.append(
            f"{AZURE_SH}: does not pass `gatewayManagementSourceCidr=\"$GATEWAY_MANAGEMENT_SOURCE_CIDR\"` to the\n"
            "  network template, so the default this guard checks above reaches no rule at all."
        )
    return failures


def _arm_groups_keep_foreign_rules(doc: dict, deploy_sh: str) -> list[str]:
    """The ARM route must leave a rule it did not declare in place.

    Ringleader writes its own inbound rules inside these two groups: one admitting SSH to the
    workstations it runs, one admitting the management band to the gateway VM. Two shapes take them
    away again, and both deploy cleanly, so neither is visible in review:

      * a `securityRules` list on the group, which a deployment sets as a WHOLE; and
      * redeploying the group at all, which resets a property the template leaves out.

    So the rules are child resources, and `deploy.sh` deploys each group only when it is absent. It
    can only do that if it looks the group up under the name the template builds, which is why the
    names are compared here rather than trusted to stay in step.
    """
    failures = []
    sh = strip_shell_comments(deploy_sh)
    for name, suffix, param in (
        ("[variables('nsgName')]", "-workstations-nsg", "workstationsNsgExists"),
        ("[variables('gatewayNsgName')]", "-gateway-nsg", "gatewayNsgExists"),
    ):
        groups = [
            r for r in doc.get("resources", [])
            if r.get("type") == "Microsoft.Network/networkSecurityGroups" and r.get("name") == name
        ]
        if len(groups) != 1:
            raise GuardError(
                f"{AZURE_ARM}: found {len(groups)} network security groups named `{name}`, expected 1.\n"
                "  If it was renamed, move this guard with it."
            )
        if "securityRules" in groups[0].get("properties", {}):
            failures.append(
                f"{AZURE_ARM}: `{name}` declares a `securityRules` list. A deployment sets that list as a\n"
                "  whole, so every re-run would delete the rule Ringleader writes in this group and leave\n"
                "  the workstations behind it unreachable until Ringleader's next pass. Declare each rule\n"
                f"  as a `{ARM_SECURITY_RULE}` child resource instead."
            )
        if f"not(parameters('{param}'))" not in json.dumps(groups[0].get("condition", "")):
            failures.append(
                f"{AZURE_ARM}: `{name}` is deployed without asking `{param}`, so a re-run redeploys a group\n"
                "  that already exists and resets its rules to the ones declared here."
            )
        if f'{param}="$' not in sh:
            failures.append(
                f"{AZURE_SH}: does not pass `{param}` to the network template, so the template cannot tell a\n"
                "  first deployment from a re-run and every re-run resets that group's rules."
            )
        if f'"${{NAME_PREFIX}}{suffix}"' not in sh:
            failures.append(
                f"{AZURE_SH}: does not name `${{NAME_PREFIX}}{suffix}`, which is what `{name}` builds. It looks\n"
                f"  the group up under that name to decide `{param}`; under any other name it finds nothing,\n"
                "  redeploys the group, and deletes Ringleader's rule on every run."
            )
    return failures


# The names the gcloud landing pad builds from NAME_PREFIX, as `VAR` -> the suffix it must carry.
# The five firewall rules are held to it by `sh_rule_create` at their create sites; these six are
# named through a variable, so they need their own check.
SH_PREFIXED_NAMES = (
    ("VPC", "vpc"),
    ("SUBNET", "workstations"),
    ("GATEWAY_SUBNET", "gateway"),
    ("GOVERNED_SUBNET", "governed"),
    ("ROUTER", "router"),
    ("NAT", "nat"),
)


# Every name the gcloud landing pad creates, as the literal it must NOT be written as. The tags
# are absent on purpose: Ringleader sets those, so they stay literal and are pinned separately.
SH_FORBIDDEN_NAME_LITERALS = (
    "ringleader-vpc",
    "ringleader-workstations",
    "ringleader-gateway",
    "ringleader-governed",
    "ringleader-router",
    "ringleader-nat",
    "ringleader-allow-ssh",
    "ringleader-allow-secondary-ssh",
    "ringleader-allow-internal",
    "ringleader-allow-gateway",
    "ringleader-allow-gateway-management",
)


def check_no_landing_pad_name_is_written_out(sources: dict[str, str]) -> list[str]:
    """No name the landing pad creates survives as a literal, at a declaration OR a use.

    `check_landing_pad_names_are_prefixed` below pins the six declarations and `sh_rule_create`
    pins the five rule creates, and between them they leave the USES unguarded: `--network
    ringleader-vpc` on a rule, `--router ringleader-router` on the NAT, the final `subnets
    describe`. Each of those reads correctly, deploys, and attaches a second organization's apply
    to the FIRST organization's resources -- or prints a self-link for a subnet that is not the one
    this run created. So the rule is stated over the whole script rather than per site.
    """
    src = strip_shell_comments(sources[GCP_SH])
    failures = []
    for literal in SH_FORBIDDEN_NAME_LITERALS:
        if re.search(r"(?<![\w-])" + re.escape(literal) + r"(?![\w-])", src):
            failures.append(
                f"{GCP_SH}: `{literal}` is written out rather than built from NAME_PREFIX.\n\n"
                "  Every name this script creates carries the prefix so a SECOND Ringleader\n"
                "  organization can apply into a project that already holds a landing pad. A literal\n"
                "  here deploys and reads correctly, and collides with -- or silently attaches to --\n"
                "  the first organization's resource at the second organization's apply."
            )
    return failures


def check_artifact_label_length_rule(sources: dict[str, str]) -> list[str]:
    """The artifact label is EXACTLY eight characters, on every route that validates it.

    The separation two organizations get from the label rests entirely on every label being the
    same length: the grant's bound is a prefix match, so `acme` reaches every `acmedev` bucket.
    The rule therefore lives at four sites, and a relaxation at any one of them reintroduces the
    overlap for the customers who took that route.
    """
    sites = (
        (AWS_VARS, '"^([a-z0-9]{8})?$"', "the artifact label validation"),
        (GCP_VARS, '"^([a-z0-9]{8})?$"', "the artifact label validation"),
        (AWS_CFN, '"^([a-z0-9]{8})?$"', "the ArtifactStorageBucketPrefix AllowedPattern"),
        (GCP_ONBOARD_SH, "'^[a-z0-9]{8}$'", "the artifact label check"),
    )
    failures = []
    for path, needle, what in sites:
        if needle not in sources[path]:
            failures.append(
                f"{path}: {what} is not `{needle}`.\n\n"
                "  The label's whole separation argument is that two labels of the SAME length can\n"
                "  never be a prefix of one another. Admit a different length on any route and two\n"
                "  organizations that took it overlap again -- `acme` reaching every `acmedev`\n"
                "  bucket -- while every other check here stays green."
            )
    return failures


def check_landing_pad_names_are_prefixed(sources: dict[str, str]) -> list[str]:
    """Every project-unique name the gcloud landing pad creates is BUILT from NAME_PREFIX.

    The names were literals until the script took the variable, and a literal was pinned by being
    matched. Hardcoding one back leaves every other check here green -- the rule creates still
    reference their own variables, and the default is still `ringleader` -- while a second
    Ringleader organization applying into the same project collides on that one resource. The
    collision is the whole reason the variable exists, and it surfaces at the customer's apply.
    """
    src = strip_shell_comments(sources[GCP_SH])
    failures = []
    for var, suffix in SH_PREFIXED_NAMES:
        want = f'{var}="${{NAME_PREFIX}}-{suffix}"'
        if want not in src:
            failures.append(
                f"{GCP_SH}: does not build `{var}` as `{want}`.\n\n"
                "  A name written out instead of built from NAME_PREFIX still deploys, and still reads\n"
                "  correctly, but a second Ringleader organization applying into this project then\n"
                "  collides on it -- which is the collision the variable exists to remove."
            )
    return failures


def check_bucket_prefix_wiring(sources: dict[str, str]) -> list[str]:
    """The prefix must be what the artifact-storage BOUND is written against -- at EVERY occurrence.

    The same rule as the tag wiring above: pinning a value nothing applies proves nothing. Here it
    matters more than usual, because the bound is the only thing between "Ringleader may manage
    the buckets it creates" and "Ringleader may read every bucket in this project". A landing pad
    that declares the prefix and then bounds the grant with a literal of its own would satisfy
    every check above while granting something else entirely.

    Every occurrence, and not merely one, because a grant is the UNION of its statements. A second,
    wider bound added beside the narrowed one reads as narrowed in review and grants the wider
    thing, and the wider thing is what the customer applied. That is the property
    `cfn_managed_bucket_prefix` already enforces on the CloudFormation template, so these two
    routes are held to it as well rather than to the presence of one needle.
    """
    want_hcl = "${local.managed_bucket_prefix}${var.artifact_storage_bucket_prefix}"
    want_sh = "${MANAGED_BUCKET_PREFIX}${ARTIFACT_STORAGE_BUCKET_PREFIX}"
    checks = (
        (AWS_TF, strip_hcl_comments, r's3:::([^"]*?)\*', "the artifact-storage ARN patterns", want_hcl),
        (GCP_TF, strip_hcl_comments, r'projects/_/buckets/([^\\"]*)', "the artifact-storage IAM condition", want_hcl),
        (GCP_ONBOARD_SH, strip_shell_comments, r'projects/_/buckets/([^\\"]*)', "the artifact-storage IAM condition", want_sh),
    )
    failures = []
    for path, strip, pattern, what, want in checks:
        found = re.findall(pattern, strip(sources[path]))
        if not found:
            failures.append(
                f"{path}: {what} does not appear at all, so nothing here reads the bound.\n\n"
                "  If the statements were restructured, move this check with them -- an unread bound\n"
                "  is an unchecked one."
            )
            continue
        distinct = sorted(set(found))
        if distinct != [want]:
            failures.append(
                f"{path}: {what} is bounded to {distinct}, not to `{want}` alone.\n\n"
                "  The prefix is pinned above, but a bound written against something else -- or a\n"
                "  SECOND, wider bound beside the narrowed one -- means the pin proves nothing about\n"
                "  what this landing pad grants. A grant is the union of its statements, so the widest\n"
                "  of them is what the customer actually applied. Bound and prefix have to be the same\n"
                "  value, by reference and not by coincidence, at every occurrence."
            )
    return failures


# Every name Ringleader finds an onboarded network by, at the resource that applies it. Terraform:
# the file, the resource type and name, the attribute, and its whole value. On AWS a subnet's and a
# VPC's name is its Name tag, and the merge is part of the value because its order is what stops a Name
# in var.tags from winning.
def _name_tag(name: str) -> str:
    return f'merge(var.tags, {{ Name = "{name}" }})'


TF_NETWORK_NAMES = (
    (AWS_TF, "aws_vpc", "workstations", "tags", _name_tag("ringleader-workstations")),
    (AWS_TF, "aws_subnet", "workstations", "tags", _name_tag("ringleader-workstations")),
    (AWS_TF, "aws_subnet", "governed", "tags", _name_tag("ringleader-governed")),
    (AWS_TF, "aws_subnet", "governed_additional", "tags", _name_tag("ringleader-governed-${each.key}")),
    (AWS_TF, "aws_subnet", "gateway", "tags", _name_tag("ringleader-gateway")),
    (AWS_TF, "aws_security_group", "workstations", "name", '"ringleader-workstations"'),
    (AWS_TF, "aws_security_group", "workstations_inbound_only", "name", '"ringleader-workstations-inbound-only"'),
    (AZURE_TF, "azurerm_virtual_network", "workstations", "name", '"${var.name_prefix}-vnet"'),
    (AZURE_TF, "azurerm_subnet", "workstations", "name", '"workstations"'),
    (AZURE_TF, "azurerm_subnet", "governed", "name", '"governed"'),
    (AZURE_TF, "azurerm_subnet", "governed_additional", "name", '"governed-${each.key}"'),
    (AZURE_TF, "azurerm_subnet", "gateway", "name", '"gateway"'),
    (GCP_TF, "google_compute_network", "workstations", "name", '"${var.name_prefix}-vpc"'),
    (GCP_TF, "google_compute_subnetwork", "workstations", "name", '"${var.name_prefix}-workstations"'),
    (GCP_TF, "google_compute_subnetwork", "additional", "name", '"${var.name_prefix}-workstations-${each.key}"'),
    (GCP_TF, "google_compute_subnetwork", "governed", "name", '"${var.name_prefix}-governed"'),
    (GCP_TF, "google_compute_subnetwork", "gateway", "name", '"${var.name_prefix}-gateway"'),
)


def _cfn_name_tag(value: str) -> str:
    return f"Tags: [{{ Key: Name, Value: {value} }}]"


# CloudFormation: the resource's logical id, its type, and the line that names it.
CFN_NETWORK_NAMES = (
    ("Vpc", "AWS::EC2::VPC", _cfn_name_tag("ringleader-workstations")),
    ("Subnet", "AWS::EC2::Subnet", _cfn_name_tag("ringleader-workstations")),
    ("GovernedSubnet", "AWS::EC2::Subnet", _cfn_name_tag("ringleader-governed")),
    ("GatewaySubnet", "AWS::EC2::Subnet", _cfn_name_tag("ringleader-gateway")),
    *(
        (
            f"AdditionalGovernedSubnet{slot}",
            "AWS::EC2::Subnet",
            _cfn_name_tag(f'!Sub "ringleader-governed-${{AdditionalGovernedSubnet{slot}Label}}"'),
        )
        for slot in range(1, 7)
    ),
    ("WorkstationsSecurityGroup", "AWS::EC2::SecurityGroup", "GroupName: ringleader-workstations"),
    ("InboundOnlySecurityGroup", "AWS::EC2::SecurityGroup", "GroupName: ringleader-workstations-inbound-only"),
)

# The ARM template builds its subnets from variables: the variable holding the name, its value, and the
# list whose one entry must take its name from that variable.
ARM_NETWORK_NAMES = (
    ("subnetName", "workstations", "workstationSubnets"),
    ("governedSubnetName", "governed", "governedSubnets"),
    ("gatewaySubnetName", "gateway", "gatewaySubnets"),
)
ARM_ADDITIONAL_NAME = "[concat(variables('governedSubnetName'), '-', items(parameters('additionalGovernedSubnets'))"


def check_network_names(sources: dict[str, str]) -> list[str]:
    """Each name Ringleader finds an onboarded network by, held at the resource that applies it.

    Every network already onboarded carries these names, and nothing here can rename one of those. So
    a renamed subnet is one Ringleader stops finding on new landing pads, while on an existing one
    the rename replaces the subnet or the group, with whatever is attached to it.
    """
    why = (
        "\n\n  Ringleader finds the onboarded network by this name, and every landing pad already\n"
        "  applied carries it. A rename here leaves Ringleader finding nothing on a new landing pad,\n"
        "  and can replace the resource on an existing one."
    )
    failures = []

    stripped = {path: strip_hcl_comments(sources[path]) for path in (AWS_TF, AZURE_TF, GCP_TF)}
    for path, rtype, name, attr, want in TF_NETWORK_NAMES:
        body = dict(hcl_resources(stripped[path], rtype)).get(name)
        got = None if body is None else hcl_attr(body, attr)
        if got != want:
            failures.append(f"{path}: `{rtype}.{name}` sets `{attr}` to `{got}`, not `{want}`.{why}")

    template = strip_yaml_comments(sources[AWS_CFN])
    for logical_id, rtype, want in CFN_NETWORK_NAMES:
        # The resource's own block: everything indented deeper than its logical id.
        blocks = re.findall(
            r"^  " + logical_id + r":[ ]*\n    Type: " + re.escape(rtype) + r"[ ]*\n((?:(?:    .*)?\n)*)", template, re.M
        )
        lines = [line.strip() for block in blocks for line in block.split("\n")]
        key = want.split(":", 1)[0]
        got = [line for line in lines if line.startswith(f"{key}:")]
        if len(blocks) != 1 or got != [want]:
            failures.append(f"{AWS_CFN}: `{logical_id}` is named by {got}, not `{want}`.{why}")

    variables = json.loads(sources[AZURE_ARM]).get("variables", {})
    for variable, want, subnets in ARM_NETWORK_NAMES:
        got = variables.get(variable)
        names = [entry.get("name") for entry in variables.get(subnets, [])]
        if got != want or names != [f"[variables('{variable}')]"]:
            failures.append(f"{AZURE_ARM}: `{subnets}` is named {names} and `{variable}` is `{got}`, not `{want}`.{why}")
    additional = [c for c in variables.get("copy", []) if c.get("name") == "additionalGovernedSubnetList"]
    got = [c.get("input", {}).get("name", "") for c in additional]
    if len(got) != 1 or not got[0].startswith(ARM_ADDITIONAL_NAME) or not got[0].endswith(".key)]"):
        failures.append(f"{AZURE_ARM}: the additional governed subnets are named {got}, not governed-<label>.{why}")
    return failures


PATHS = sorted({s.path for lit in LITERALS for s in lit.sites} | {GCP_TF, GCP_SH, AZURE_VARS, AZURE_SH, AWS_VARS, GCP_VARS, AWS_CFN, AZURE_ARM})


def check_all(sources: dict[str, str]) -> list[str]:
    """Every literal and every wiring rule, against sources already read.

    A `GuardError` from any one check is COLLECTED rather than raised on, so a renamed anchor in
    one artifact does not hide a real weakening in the next -- the whole report is printed once.
    """
    failures: list[str] = []
    for literal in LITERALS:
        try:
            failures += check_literal(literal, sources)
        except GuardError as err:
            failures.append(str(err))
    for check, src in ((check_terraform_wiring, sources[GCP_TF]), (check_shell_wiring, sources[GCP_SH])):
        try:
            failures += check(src)
        except GuardError as err:
            failures.append(str(err))
    for cross in (
        check_management_port_wiring,
        check_azure_management_wiring,
        check_management_default_follows_ssh,
        check_bucket_prefix_wiring,
        check_landing_pad_names_are_prefixed,
        check_no_landing_pad_name_is_written_out,
        check_artifact_label_length_rule,
        check_network_names,
    ):
        try:
            failures += cross(sources)
        except GuardError as err:
            failures.append(str(err))
    return failures


def main(root: Path = REPO_ROOT) -> int:
    sources: dict[str, str] = {}
    failures: list[str] = []
    for path in PATHS:
        try:
            sources[path] = (root / path).read_text(encoding="utf-8")
        except OSError as err:
            failures.append(
                f"{path}: cannot read it ({err}).\n\n"
                "  It names a literal Ringleader sets on a machine in a customer's account. If it\n"
                "  moved, move this guard with it."
            )
    if failures:
        return _report(failures)

    failures = check_all(sources)
    if failures:
        return _report(failures)

    print(f"Published literals intact across {len(LITERALS)} contracts:")
    for literal in LITERALS:
        print(f"  ok  {literal.value}  ({literal.name}, {len(literal.sites)} sites)")
    print(f"Network names intact at {len(TF_NETWORK_NAMES) + len(CFN_NETWORK_NAMES) + len(ARM_NETWORK_NAMES) + 1} resources.")
    return 0


def _report(failures: list[str]) -> int:
    print("A landing pad no longer names what Ringleader sets:\n", file=sys.stderr)
    for f in failures:
        print(f"  * {f}\n", file=sys.stderr)
    print(
        "A landing pad is applied once, by the customer, in their own account -- we hold no\n"
        "credentials there and cannot re-apply it. A value that has shipped is permanent: renaming\n"
        "it here does not fix the customers who applied the old one, it breaks them.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
