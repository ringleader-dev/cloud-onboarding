"""`azure/arm/deploy.sh` grants nothing outside the resource group it is given.

Nothing else here executes `deploy.sh`, and `check_route_parity.py` reads the templates it deploys and
not the commands that deploy them. So these run the script against a stub `az` on `PATH`, which records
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

# Records every call on one line, then answers the reads the script makes.
AZ_STUB = f"""#!/bin/sh
printf '%s ' "$@" | tr '\\n' ' ' >> "$CALLS"
printf '\\n' >> "$CALLS"
case "$*" in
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
        env = dict(os.environ)
        env.update(BASE_ENV)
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


if __name__ == "__main__":
    unittest.main()
