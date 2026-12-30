"""`aws/cloudformation/deploy.sh` changes nothing outside its stack unless asked.

cfn-lint reads the template and nothing else here executes `deploy.sh`, so the two changes it can
make outside the stack have no other check. One removes every rule from the VPC's default security
group, where a wrong call cuts the traffic of whatever carries the group and nobody at Ringleader
can put it back. The other creates EC2's service-linked role for spot instances, which an account
holds only one of.

So these run `deploy.sh` against stub `aws` and `openssl` commands on `PATH`. The `aws` stub records
its arguments and answers the script's reads with fixed ids. Nothing reaches AWS and nothing needs
credentials. The assertions are about which commands the script runs, and with which arguments.

Run it:  python3 -m unittest discover -s .github/scripts -t .github/scripts -v
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "aws" / "cloudformation" / "deploy.sh"

BASE_ENV = {
    "ISSUER_URL": "https://oidc.example",
    "ORG_UID": "00000000-0000-4000-8000-000000000000",
    "REGION_INDEX": "0",
}

VPC_ID = "vpc-0123456789abcdef0"
GROUP_ID = "sg-0fedcba9876543210"

# deploy.sh pipes `openssl s_client` into `openssl x509 -fingerprint`, and keeps what follows the
# `=`. Answering both calls with one fingerprint line gives it the 40 hex digits it checks for. The
# stub reads its input first, because the script runs under `pipefail` and a writer whose reader
# has gone fails the pipeline.
OPENSSL_STUB = "#!/bin/sh\ncat > /dev/null\necho 'sha1 Fingerprint=" + ":".join(["AB"] * 20) + "'\n"

# Records every call, then answers the reads the two steps make. $INBOUND and $OUTBOUND are the rule
# ids the default group holds, as the tab-separated line `--output text` prints. $GET_ROLE is the
# error the role lookup fails with, empty when the role exists, and $CREATE_ROLE the exit status of
# the create.
AWS_STUB = f"""#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
case "$*" in
  *describe-stacks*SubnetId*) [ -z "${{NO_STACK-}}" ] || {{ echo "$NO_STACK" >&2; exit 254; }}; echo "${{STACK_SUBNET-subnet-0123}}" ;;
  *describe-stacks*VpcId*) echo "${{STACK_VPC-{VPC_ID}}}" ;;
  *describe-security-groups*) echo "{GROUP_ID}" ;;
  *describe-security-group-rules*false*) printf '%s\\n' "$INBOUND" ;;
  *describe-security-group-rules*true*) printf '%s\\n' "$OUTBOUND" ;;
  "iam get-role "*) [ -z "$GET_ROLE" ] || {{ echo "$GET_ROLE" >&2; exit 254; }} ;;
  "iam create-service-linked-role "*) exit "${{CREATE_ROLE:-0}}" ;;
esac
exit 0
"""


def run(extra: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess, list[str]]:
    """Run deploy.sh with the stubs first on PATH. Returns the result and its `aws` calls."""
    with tempfile.TemporaryDirectory() as bindir:
        for name, body in (("aws", AWS_STUB), ("openssl", OPENSSL_STUB)):
            stub = Path(bindir) / name
            stub.write_text(body)
            stub.chmod(0o755)
        calls = Path(bindir) / "calls"
        calls.write_text("")
        env = dict(os.environ)
        env.update(BASE_ENV)
        env.update({"INBOUND": "sgr-0aaa", "OUTBOUND": "sgr-0bbb\tsgr-0ccc"})
        env.update(extra or {})
        env["CALLS"] = str(calls)
        env["PATH"] = f"{bindir}{os.pathsep}{env['PATH']}"
        got = subprocess.run(
            ["bash", str(DEPLOY)], capture_output=True, text=True, env=env, cwd=DEPLOY.parent
        )
        return got, calls.read_text().splitlines()


def ec2_calls(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("ec2 ")]


def iam_calls(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("iam ")]


class TheDefaultGroupIsLeftAloneUntilAskedFor(unittest.TestCase):
    """A customer who re-runs deploy.sh without the variable is not asking for anything new."""

    def test_a_run_on_the_defaults_makes_no_ec2_call(self):
        got, calls = run()
        self.assertEqual(got.returncode, 0, f"deploy.sh failed on its defaults:\n{got.stderr}")
        self.assertTrue(
            any(c.startswith("cloudformation deploy ") for c in calls),
            f"the stub recorded no stack deploy, so this test proves nothing: {calls}",
        )
        self.assertEqual(
            ec2_calls(calls),
            [],
            "deploy.sh called EC2 with RESTRICT_DEFAULT_SECURITY_GROUP unset. A workstation that "
            "names no security group gets its outbound traffic from the VPC's default group, so "
            "emptying it by default cuts that traffic on a customer's next run.",
        )

    def test_false_makes_no_ec2_call_either(self):
        got, calls = run({"RESTRICT_DEFAULT_SECURITY_GROUP": "false"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(ec2_calls(calls), [])


class TheDefaultGroupIsEmptiedWhenAskedFor(unittest.TestCase):
    """Switched on, every rule the group holds is removed, in both directions."""

    def test_both_directions_are_revoked_by_rule_id(self):
        got, calls = run({"RESTRICT_DEFAULT_SECURITY_GROUP": "true"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn(
            f"ec2 revoke-security-group-ingress --region us-east-1 --group-id {GROUP_ID} "
            "--security-group-rule-ids sgr-0aaa",
            calls,
            "the inbound rule of the default group was not revoked",
        )
        self.assertIn(
            f"ec2 revoke-security-group-egress --region us-east-1 --group-id {GROUP_ID} "
            "--security-group-rule-ids sgr-0bbb sgr-0ccc",
            calls,
            "the outbound rules of the default group were not revoked, one argument per rule id",
        )

    def test_the_group_is_the_default_one_of_the_stacks_vpc(self):
        _, calls = run({"RESTRICT_DEFAULT_SECURITY_GROUP": "true"})
        lookup = [c for c in calls if c.startswith("ec2 describe-security-groups ")]
        self.assertEqual(len(lookup), 1, f"expected one lookup of the group, got {lookup}")
        self.assertIn(f"Name=vpc-id,Values={VPC_ID}", lookup[0])
        self.assertIn(
            "Name=group-name,Values=default",
            lookup[0],
            "the lookup is not limited to the group named `default`, so it could return one of the "
            "two workstation groups and deploy.sh would empty that instead",
        )

    def test_the_rules_are_removed_after_the_stack_deploys(self):
        _, calls = run({"RESTRICT_DEFAULT_SECURITY_GROUP": "true"})
        deploy = next(i for i, c in enumerate(calls) if c.startswith("cloudformation deploy "))
        first_ec2 = next(i for i, c in enumerate(calls) if c.startswith("ec2 "))
        self.assertLess(
            deploy,
            first_ec2,
            "EC2 was called before the stack deployed, when a new stack has no VPC yet",
        )

    def test_a_group_that_is_already_empty_is_not_revoked(self):
        # A revoke with no rule id asks EC2 for nothing, so a second run skips both.
        got, calls = run({"RESTRICT_DEFAULT_SECURITY_GROUP": "true", "INBOUND": "", "OUTBOUND": ""})
        self.assertEqual(got.returncode, 0, f"a second run on an empty group failed:\n{got.stderr}")
        self.assertEqual([c for c in calls if "revoke-security-group" in c], [])

    def test_only_the_direction_that_holds_rules_is_revoked(self):
        got, calls = run({"RESTRICT_DEFAULT_SECURITY_GROUP": "true", "INBOUND": ""})
        self.assertEqual(got.returncode, 0, got.stderr)
        revokes = [c.split()[1] for c in calls if "revoke-security-group" in c]
        self.assertEqual(revokes, ["revoke-security-group-egress"])


class TheSwitchIsRefusedWhereItCannotWork(unittest.TestCase):
    """A refusal comes before the stack deploys, so a bad value changes nothing."""

    def assert_refused_before_deploying(self, extra: dict[str, str], why: str):
        got, calls = run(extra)
        self.assertNotEqual(got.returncode, 0, why)
        self.assertEqual(calls, [], f"deploy.sh called aws before refusing: {calls}")

    def test_it_needs_the_network_this_stack_creates(self):
        self.assert_refused_before_deploying(
            {"RESTRICT_DEFAULT_SECURITY_GROUP": "true", "CREATE_NETWORK": "false"},
            "deploy.sh accepted the switch with CREATE_NETWORK=false. The stack then creates no "
            "VPC, and a customer who set it for a compliance scan would believe a group was empty.",
        )

    def test_a_value_that_is_not_true_or_false_is_refused(self):
        self.assert_refused_before_deploying(
            {"RESTRICT_DEFAULT_SECURITY_GROUP": "yes"},
            "deploy.sh accepted RESTRICT_DEFAULT_SECURITY_GROUP=yes and treated it as off",
        )

    def test_a_stack_with_no_vpc_output_stops_the_run(self):
        # `--output text` prints nothing when the stack has no VpcId output, and None when it has
        # no outputs at all.
        for answer in ("", "None"):
            with self.subTest(answer=answer):
                got, calls = run({"RESTRICT_DEFAULT_SECURITY_GROUP": "true", "STACK_VPC": answer})
                self.assertNotEqual(got.returncode, 0, "deploy.sh went on without a VPC id")
                self.assertEqual(
                    ec2_calls(calls), [], "EC2 was called with no VPC to limit the lookup to"
                )


class TheSpotRoleIsCreatedOnlyWhenAskedForAndMissing(unittest.TestCase):
    CREATE = "iam create-service-linked-role --region us-east-1 --aws-service-name spot.amazonaws.com"

    def test_a_run_on_the_defaults_makes_no_iam_call(self):
        got, calls = run({"GET_ROLE": "NoSuchEntity"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertTrue(any(c.startswith("cloudformation deploy ") for c in calls), calls)
        self.assertEqual(iam_calls(calls), [])

    def test_a_missing_role_is_created_after_the_stack_deploys(self):
        got, calls = run({"CREATE_SPOT_SERVICE_LINKED_ROLE": "true", "GET_ROLE": "NoSuchEntity"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn(self.CREATE, calls)
        deploy = next(i for i, c in enumerate(calls) if c.startswith("cloudformation deploy "))
        self.assertLess(deploy, calls.index(self.CREATE))

    def test_an_existing_role_is_left_alone(self):
        got, calls = run({"CREATE_SPOT_SERVICE_LINKED_ROLE": "true"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(
            iam_calls(calls), ["iam get-role --region us-east-1 --role-name AWSServiceRoleForEC2Spot"]
        )

    def test_a_refused_lookup_creates_nothing_and_shows_the_error(self):
        got, calls = run({"CREATE_SPOT_SERVICE_LINKED_ROLE": "true", "GET_ROLE": "AccessDenied"})
        self.assertNotEqual(got.returncode, 0)
        self.assertIn("AccessDenied", got.stderr)
        self.assertNotIn(self.CREATE, calls)

    def test_a_refused_create_fails_the_run(self):
        got, calls = run(
            {"CREATE_SPOT_SERVICE_LINKED_ROLE": "true", "GET_ROLE": "NoSuchEntity", "CREATE_ROLE": "254"}
        )
        self.assertIn(self.CREATE, calls)
        self.assertNotEqual(got.returncode, 0, "deploy.sh reported success without the role")

    def test_a_refused_create_leaves_no_other_step_undone(self):
        got, calls = run(
            {
                "CREATE_SPOT_SERVICE_LINKED_ROLE": "true",
                "RESTRICT_DEFAULT_SECURITY_GROUP": "true",
                "GET_ROLE": "NoSuchEntity",
                "CREATE_ROLE": "254",
            }
        )
        self.assertNotEqual(got.returncode, 0)
        self.assertEqual(len([c for c in calls if "revoke-security-group" in c]), 2, calls)
        self.assertEqual(calls[-1], self.CREATE, "a step after the role create was skipped")

    def test_a_value_that_is_not_true_or_false_is_refused_before_deploying(self):
        got, calls = run({"CREATE_SPOT_SERVICE_LINKED_ROLE": "yes"})
        self.assertNotEqual(got.returncode, 0)
        self.assertEqual(calls, [])


MISSING = "An error occurred (ValidationError) when calling the DescribeStacks operation: Stack with id ringleader-onboarding does not exist"


def governed(calls: list[str]) -> dict[str, str]:
    """The additional governed subnets the stack deploy was given, by label. None when it was given no slot."""
    deploy = next(c for c in calls if c.startswith("cloudformation deploy "))
    values = dict(word.split("=", 1) for word in deploy.split() if word.startswith("AdditionalGovernedSubnet"))
    if not values:
        return None
    slots = [(values[f"AdditionalGovernedSubnet{n}Label"], values[f"AdditionalGovernedSubnet{n}Cidr"]) for n in range(1, 7)]
    return {label: cidr for label, cidr in slots if cidr}


class ANewNetworkGetsSeveralGovernedSubnets(unittest.TestCase):
    """Three beside the first, in the ranges the Terraform module gives them."""

    def given(self, **env: str) -> dict[str, str]:
        got, calls = run({"NO_STACK": MISSING, **env})
        self.assertEqual(got.returncode, 0, got.stderr)
        return governed(calls)

    def test_on_the_defaults(self):
        self.assertEqual(self.given(), {"2": "10.60.128.0/20", "3": "10.60.144.0/20", "4": "10.60.160.0/20"})

    def test_in_a_second_region(self):
        self.assertEqual(self.given(REGION_INDEX="1")["2"], "10.61.128.0/20")

    def test_in_a_vpc_range_of_your_own(self):
        self.assertEqual(
            # AWS reads a range by its network address, so the host bits here change nothing.
            self.given(VPC_CIDR="172.16.64.9/20"),
            {"2": "172.16.72.0/24", "3": "172.16.73.0/24", "4": "172.16.74.0/24"},
        )

    def test_one_that_overlaps_a_range_you_gave_is_left_out(self):
        self.assertEqual(self.given(SUBNET_CIDR="10.60.128.0/19"), {"4": "10.60.160.0/20"})
        self.assertEqual(self.given(GATEWAY_SUBNET_CIDR="10.60.175.0/24"), {"2": "10.60.128.0/20", "3": "10.60.144.0/20"})

    def test_none_in_a_vpc_too_small_for_them(self):
        self.assertIsNone(self.given(VPC_CIDR="192.168.0.0/25", SUBNET_CIDR="192.168.0.0/28"))

    def test_none_when_you_turn_them_off(self):
        for env in ({"CREATE_GOVERNED_SUBNET": "false"}, {"EGRESS_CONTROL": "false"}, {"CREATE_NETWORK": "false"}):
            with self.subTest(env):
                self.assertIsNone(self.given(**env))
        self.assertEqual(self.given(ADDITIONAL_GOVERNED_SUBNETS="none"), {})

    def test_your_own_list_replaces_them(self):
        self.assertEqual(self.given(ADDITIONAL_GOVERNED_SUBNETS="team-a=10.60.208.0/20"), {"team-a": "10.60.208.0/20"})

    def test_a_stack_without_a_network_yet_counts_as_new(self):
        got, calls = run({"STACK_SUBNET": ""})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(sorted(governed(calls)), ["2", "3", "4"])


class AnExistingNetworkKeepsWhatItHas(unittest.TestCase):
    def test_a_re_run_passes_no_slot(self):
        got, calls = run()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIsNone(governed(calls), "a slot passed on a re-run changes the subnets of an applied stack")

    def test_a_failed_lookup_deploys_nothing(self):
        got, calls = run({"NO_STACK": "An error occurred (AccessDenied) when calling the DescribeStacks operation"})
        self.assertNotEqual(got.returncode, 0)
        self.assertIn("AccessDenied", got.stderr)
        self.assertFalse([c for c in calls if c.startswith("cloudformation deploy ")], calls)


if __name__ == "__main__":
    unittest.main()
