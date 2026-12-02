"""Every value a standalone example's tfvars file offers must reach the module.

`terraform.tfvars` is where a customer turns a grant off, and Terraform only WARNS about a value for a
variable the root module does not declare. So a line the example offers and `main.tf` does not pass is
an opt-out that is ignored: the plan is green, and the grant the customer declined is made.

Run it:  python3 -m unittest discover -s .github/scripts -t .github/scripts -v
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from check_trust_pins import strip_hcl_comments

ROOT = Path(__file__).resolve().parents[2]
CLOUDS = ("aws", "azure", "gcp")

# An assignment at the start of a line, live or commented out.
OFFERED = re.compile(r"^(?:# ?)?([a-z][a-z0-9_]*)[ ]*=[ ]", re.M)


def offered(tfvars: str) -> set[str]:
    return set(OFFERED.findall(tfvars))


def ignored(tfvars: str, main_tf: str) -> set[str]:
    """The names the tfvars file offers that main.tf does not declare, or does not pass on under that name."""
    src = strip_hcl_comments(main_tf)
    declared = set(re.findall(r'^variable\s+"([^"]+)"', src, re.M))
    passed = set(re.findall(r"^[ \t]*(\w+)[ \t]*=[ \t]*var\.\1[ \t]*$", src, re.M))
    return offered(tfvars) - (declared & passed)


class EveryOfferedValueReachesTheModule(unittest.TestCase):
    def test_the_shipped_examples(self):
        for cloud in CLOUDS:
            with self.subTest(cloud=cloud):
                example = ROOT / cloud / "terraform" / "examples" / "standalone"
                tfvars = (example / "terraform.tfvars.example").read_text(encoding="utf-8")
                # A reader that finds nothing would pass everything.
                self.assertIn("enable_workstation_identities", offered(tfvars))
                self.assertEqual(
                    ignored(tfvars, (example / "main.tf").read_text(encoding="utf-8")),
                    set(),
                    f"{cloud}: terraform.tfvars.example offers these and main.tf ignores them",
                )


class TheCheckHasTeeth(unittest.TestCase):
    def test_an_undeclared_value_is_reported(self):
        self.assertEqual(ignored("# enable_x = false\n", 'variable "region" {}\n'), {"enable_x"})

    def test_a_declared_value_nothing_uses_is_reported(self):
        self.assertEqual(ignored("enable_x = false\n", 'variable "enable_x" {}\n# var.enable_x\n'), {"enable_x"})

    def test_a_value_passed_as_another_argument_is_reported(self):
        self.assertEqual(
            ignored("enable_x = false\n", 'variable "enable_x" {}\nmodule "m" {\n  enable_y = var.enable_x\n}\n'),
            {"enable_x"},
        )

    def test_a_passed_value_is_not(self):
        self.assertEqual(ignored("# enable_x = false\n", 'variable "enable_x" {}\nmodule "m" {\n  enable_x = var.enable_x\n}\n'), set())


if __name__ == "__main__":
    unittest.main()
