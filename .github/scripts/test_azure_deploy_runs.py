"""`azure/arm/deploy.sh` grants nothing outside the resource group it is given.

Nothing else here executes `deploy.sh`, and `check_route_parity.py` reads the templates it deploys and
not the commands that deploy them. So these run the script against a stub `az` on `PATH`, which records
its arguments and answers the script's reads with fixed ids. Nothing reaches Azure and nothing needs
credentials. The assertions are about which commands the script runs, and with which arguments.

Run it:  python3 -m unittest discover -s .github/scripts -t .github/scripts -v
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "azure" / "arm" / "deploy.sh"

PRINCIPAL = "11111111-2222-4333-8444-555555555555"

BASE_ENV = {
    "RG": "workstations",
    "ISSUER_URL": "https://oidc.example",
    "ORG_UID": "00000000-0000-4000-8000-000000000000",
    "REGION_INDEX": "0",
}

# Records every call on one line, then answers the reads the script makes.
AZ_STUB = f"""#!/bin/sh
printf '%s ' "$@" | tr '\\n' ' ' >> "$CALLS"
printf '\\n' >> "$CALLS"
case "$*" in
  "ad app list "*) echo app-id ;;
  "ad sp show "*) echo {PRINCIPAL} ;;
  "network vnet list "*) [ -z "$LIVE_SUBNETS" ] || echo ringleader-vnet ;;
  "network vnet subnet list "*addressPrefixes*) printf '%b' "$LIVE_SUBNETS" ;;
  "network vnet show "*) printf 'vnet-id\\neastus\\n' ;;
  "network watcher list "*) printf 'NetworkWatcherRG\\tNetworkWatcher_eastus\\teastus\\n' ;;
esac
exit 0
"""


def run(extra: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess, list[str]]:
    """Run deploy.sh with the stub first on PATH. Returns the result and its `az` calls."""
    with tempfile.TemporaryDirectory() as bindir:
        stub = Path(bindir) / "az"
        stub.write_text(AZ_STUB)
        stub.chmod(0o755)
        calls = Path(bindir) / "calls"
        calls.write_text("")
        env = dict(os.environ)
        env.update(BASE_ENV)
        env["LIVE_SUBNETS"] = ""
        env.update(extra or {})
        env["CALLS"] = str(calls)
        env["PATH"] = f"{bindir}{os.pathsep}{env['PATH']}"
        got = subprocess.run(["bash", str(DEPLOY)], capture_output=True, text=True, env=env, cwd=DEPLOY.parent)
        return got, calls.read_text().splitlines()


def writes(calls: list[str]) -> list[str]:
    """The calls that change something in Azure, leaving out the Entra directory (`az ad`) and reads."""
    verbs = ((c, c.split(" -", 1)[0].split()[-1]) for c in calls if not c.startswith("ad "))
    return [c for c, verb in verbs if verb not in ("show", "list")]


class EveryGrantIsMadeInTheResourceGroup(unittest.TestCase):
    def test_a_run_on_the_defaults_deploys_into_the_group_and_prints_the_values(self):
        got, calls = run()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn("hand these back to Ringleader", got.stdout)
        made = writes(calls)
        self.assertEqual(len(made), 2, f"the role and the network: {made}")
        for call in made:
            self.assertTrue(
                call.startswith("deployment group create --resource-group workstations "),
                f"deploy.sh creates something outside the resource group, so a customer who owns only the group cannot finish: {call}",
            )
        self.assertIn("azuredeploy.json ", made[0])
        self.assertIn(f"principalId={PRINCIPAL} ", made[0])

    def test_flow_logs_are_the_only_thing_outside_it(self):
        got, calls = run({"CREATE_FLOW_LOGS": "true"})
        self.assertEqual(got.returncode, 0, got.stderr)
        outside = [c for c in writes(calls) if not c.startswith("deployment group create --resource-group workstations ")]
        self.assertEqual(len(outside), 1, outside)
        self.assertTrue(outside[0].startswith("deployment group create --resource-group NetworkWatcherRG "), outside[0])
        self.assertIn("azuredeploy-flowlogs.json ", outside[0])


def governed(calls: list[str]) -> dict[str, str]:
    """The additional governed subnets the network deployment was given, by label."""
    deploy = next(c for c in calls if "azuredeploy-network.json" in c)
    return json.loads(re.search(r"additionalGovernedSubnets=(\{.*?\})", deploy).group(1))


class ANewNetworkGetsSeveralGovernedSubnets(unittest.TestCase):
    """Three beside the first, in the ranges the Terraform module gives them."""

    def given(self, **env: str) -> dict[str, str]:
        got, calls = run(env)
        self.assertEqual(got.returncode, 0, got.stderr)
        return governed(calls)

    def test_on_the_defaults(self):
        self.assertEqual(self.given(), {"2": "10.70.128.0/20", "3": "10.70.144.0/20", "4": "10.70.160.0/20"})

    def test_in_a_vnet_range_of_your_own(self):
        self.assertEqual(self.given(VNET_CIDR="172.16.0.0/16")["4"], "172.16.160.0/20")

    def test_one_that_overlaps_a_range_you_gave_is_left_out(self):
        self.assertEqual(self.given(SUBNET_CIDR="10.70.128.0/19"), {"4": "10.70.160.0/20"})

    def test_none_where_the_derived_workstations_subnet_takes_their_half(self):
        self.assertEqual(self.given(VNET_CIDR="10.9.0.0/23"), {})
        self.assertEqual(sorted(self.given(VNET_CIDR="10.9.0.0/23", SUBNET_CIDR="10.9.0.0/26")), ["2", "3", "4"])

    def test_none_when_you_turn_them_off(self):
        for env in ({"CREATE_GOVERNED_SUBNET": "false"}, {"EGRESS_CONTROL": "0"}, {"ADDITIONAL_GOVERNED_SUBNETS": "none"}):
            with self.subTest(env):
                self.assertEqual(self.given(**env), {})

    def test_your_own_list_replaces_them(self):
        self.assertEqual(self.given(ADDITIONAL_GOVERNED_SUBNETS="team-a=10.70.208.0/20"), {"team-a": "10.70.208.0/20"})

    def test_a_bad_list_stops_the_run_before_it_creates_anything(self):
        got, calls = run({"ADDITIONAL_GOVERNED_SUBNETS": "Team_A=10.70.208.0/20"})
        self.assertNotEqual(got.returncode, 0)
        self.assertEqual(calls, [])


class AnExistingNetworkKeepsWhatItHas(unittest.TestCase):
    """The VNet's subnets are deployed as one list, so one the script does not pass is deleted."""

    FIRST = "workstations\\t10.70.1.0/24\\ngoverned\\t10.70.224.0/20\\ngateway\\t10.70.240.0/24\\n"

    def test_a_vnet_with_one_governed_subnet_gains_none(self):
        got, calls = run({"LIVE_SUBNETS": self.FIRST})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(governed(calls), {})

    def test_the_additional_ones_it_has_are_passed_back(self):
        got, calls = run({"LIVE_SUBNETS": self.FIRST + "governed-2\\t10.70.128.0/20\\ngoverned-team-a\\t10.70.208.0/20\\n"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(governed(calls), {"2": "10.70.128.0/20", "team-a": "10.70.208.0/20"})


if __name__ == "__main__":
    unittest.main()
