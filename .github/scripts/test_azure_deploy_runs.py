"""`azure/arm/deploy.sh` grants the one role it puts on a customer's SUBSCRIPTION only when it should.

Nothing else here executes `deploy.sh`, and `check_route_parity.py` reads the template it deploys and
not the command that deploys it. So these run the script against a stub `az` on `PATH`, which records
its arguments and answers the script's reads with fixed ids. Nothing reaches Azure and nothing needs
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
DEPLOY = ROOT / "azure" / "arm" / "deploy.sh"

PRINCIPAL = "11111111-2222-4333-8444-555555555555"

BASE_ENV = {
    "RG": "workstations",
    "ISSUER_URL": "https://oidc.example",
    "ORG_UID": "00000000-0000-4000-8000-000000000000",
    "REGION_INDEX": "0",
}

# Records every call on one line, then answers the reads the script makes. $SUB_STATUS is what the
# subscription deployment exits with.
AZ_STUB = f"""#!/bin/sh
printf '%s ' "$@" | tr '\\n' ' ' >> "$CALLS"
printf '\\n' >> "$CALLS"
case "$*" in
  "deployment sub create "*) exit "${{SUB_STATUS:-0}}" ;;
  "group show "*) echo "${{RG_LOCATION:-eastus}}" ;;
  "ad app list "*) echo app-id ;;
  "ad sp show "*) echo {PRINCIPAL} ;;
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
        env = {k: v for k, v in os.environ.items() if k != "MACHINE_TYPE_LIST"}
        env.update(BASE_ENV)
        env.update(extra or {})
        env["CALLS"] = str(calls)
        env["PATH"] = f"{bindir}{os.pathsep}{env['PATH']}"
        got = subprocess.run(["bash", str(DEPLOY)], capture_output=True, text=True, env=env, cwd=DEPLOY.parent)
        return got, calls.read_text().splitlines()


def subscription_deployments(calls: list[str]) -> list[str]:
    return [c for c in calls if c.startswith("deployment sub ")]


def flag(call: str, name: str) -> str:
    return call.split(f"{name} ", 1)[1].split(" ", 1)[0]


class TheVmSizeListIsGrantedByDefault(unittest.TestCase):
    def test_a_run_on_the_defaults_deploys_it_to_the_same_principal(self):
        got, calls = run()
        self.assertEqual(got.returncode, 0, got.stderr)
        sub = subscription_deployments(calls)
        self.assertEqual(len(sub), 1, f"expected one subscription deployment, got {sub}")
        self.assertIn("azuredeploy-machinetypes.json", sub[0])
        self.assertIn(f"principalId={PRINCIPAL} ", sub[0])
        self.assertIn("roleName=Ringleader Workstation Operator ", sub[0])

    def test_the_role_follows_the_role_name(self):
        # A custom role's display name is unique per Entra directory, so a second organization that
        # renamed the first role would otherwise be refused on this one.
        got, calls = run({"ROLE_NAME": "Acme Operator"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn("roleName=Acme Operator ", subscription_deployments(calls)[0])

    def test_it_is_the_last_thing_deployed(self):
        got, calls = run({"CREATE_FLOW_LOGS": "true"})
        self.assertEqual(got.returncode, 0, got.stderr)
        deployments = [c for c in calls if c.startswith("deployment ") and " create " in c]
        self.assertEqual(len(deployments), 4, f"the role, the network, the flow logs and the list: {deployments}")
        self.assertTrue(
            deployments[-1].startswith("deployment sub create "),
            "a deployment follows the one that needs rights on the subscription, so a customer without "
            "them is left without it",
        )


class TheVmSizeListCanBeLeftOut(unittest.TestCase):
    def test_zero_touches_nothing_on_the_subscription(self):
        got, calls = run({"MACHINE_TYPE_LIST": "0"})
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertTrue(any(c.startswith("deployment group create ") for c in calls), "the stub recorded no deployment")
        self.assertEqual(subscription_deployments(calls), [])
        self.assertIn("hand these back to Ringleader", got.stdout)


class ARefusalSaysWhatToDo(unittest.TestCase):
    def test_a_failed_grant_stops_the_run_and_names_the_way_out(self):
        got, _ = run({"SUB_STATUS": "1"})
        self.assertNotEqual(got.returncode, 0, "deploy.sh reported success without the grant it was asked for")
        self.assertIn("MACHINE_TYPE_LIST=0", got.stderr)
        # Whoever runs the deployment by hand needs this id, and the script prints it nowhere else.
        self.assertIn(f"principalId={PRINCIPAL}", got.stderr)

    def test_it_still_prints_the_values_to_hand_back(self):
        got, _ = run({"SUB_STATUS": "1"})
        self.assertIn("hand these back to Ringleader", got.stdout)


class TheDeploymentRecordIsItsOwnPerRegionAndPad(unittest.TestCase):
    """Azure refuses to reuse a subscription deployment's name from a second region."""

    def name(self, **extra: str) -> str:
        got, calls = run(extra)
        self.assertEqual(got.returncode, 0, got.stderr)
        return flag(subscription_deployments(calls)[0], "--name")

    def test_two_regions_never_share_a_name_even_when_it_is_cut_short(self):
        long_group = "g" * 90  # the longest name Azure allows a resource group
        names = {self.name(RG=long_group, RG_LOCATION=loc) for loc in ("eastus", "westeurope")}
        self.assertEqual(len(names), 2, names)
        for name in names:
            self.assertLessEqual(len(name), 64, "Azure refuses a deployment name over 64 characters")

    def test_two_groups_in_one_region_do_not_share_a_name(self):
        self.assertNotEqual(self.name(RG="team-a"), self.name(RG="team-b"))


if __name__ == "__main__":
    unittest.main()
