import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


class AbiCompatibilityTest(unittest.TestCase):
    def test_registry_interface_break_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "src").mkdir()
            (repo / "lib").mkdir()
            (repo / "shell").mkdir()
            for name in ("check_abi.sh", "create_artifacts.sh"):
                shutil.copy2(ROOT / "shell" / name, repo / "shell" / name)
            # Adding an export must not require a parallel edit to the fixture inventory.
            publisher = repo / "shell" / "create_artifacts.sh"
            publisher.write_text(publisher.read_text() + '\nextract_abi '
                                 '"$ROOT_DIR/out/InventoryProbe.sol/InventoryProbe.json" "${ARTIFACTS}"\n')
            (repo / "foundry.toml").write_text('[profile.default]\nsolc = "0.8.20"\n')
            (repo / ".gitignore").write_text("out/\ncache/\n")
            contracts = set(re.findall(
                r'^extract_abi "\$ROOT_DIR/out/[^/]+\.sol/([A-Za-z0-9_]+)\.json"',
                publisher.read_text(), re.MULTILINE,
            ))
            self.assertIn("ICredibleRegistry", contracts)
            # The ABI checker also covers this unpublished operational contract.
            for name in sorted(contracts | {"AdminVerifierWhitelist"}):
                (repo / "src" / f"{name}.sol").write_text(
                    f"pragma solidity 0.8.20;\ninterface {name} {{\n"
                    "function lastCredibleBlock() external view returns (uint256);\n}\n"
                )

            env = os.environ.copy()
            env.pop("FOUNDRY_PROFILE", None)
            env.update(GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
                       GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")

            def run(*args):
                return subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True)

            for args in (("init", "-q"), ("add", "."), ("commit", "-qm", "Baseline"),
                         ("tag", "baseline"), ("commit", "--allow-empty", "-qm", "Current")):
                result = run("git", *args)
                self.assertEqual(result.returncode, 0, result.stderr)

            unchanged = run("bash", "shell/check_abi.sh", "baseline")
            self.assertEqual(unchanged.returncode, 0, unchanged.stdout + unchanged.stderr)

            interface = repo / "src" / "ICredibleRegistry.sol"
            interface.write_text(interface.read_text().replace("lastCredibleBlock()", "renamedBlock()"))
            broken = run("bash", "shell/check_abi.sh", "baseline")
            self.assertEqual(broken.returncode, 2, broken.stdout + broken.stderr)
            self.assertIn("ICredibleRegistry: functions entry 'lastCredibleBlock()'", broken.stdout)


if __name__ == "__main__":
    unittest.main()
