"""Exercise smoke-script exit handling without a device or network capability."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/test/validate-hardware.sh"


class HardwareExitTests(unittest.TestCase):
    def probe(self, scenario):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                "cat": '#!/bin/sh\n[ "$1" = /etc/openwrt_release ]\n',
                "fake-agent": """#!/bin/sh
case "$1" in
  --version) exit 0 ;;
  doctor) [ "$2" = --interface ] && [ "$3" = fake0 ] || exit 8
          [ "$SCENARIO" != doctor ] || exit 7 ;;
  run) [ "$2" = --interface ] && [ "$3" = fake0 ] || exit 8
       [ "$SCENARIO" != early ] || exit 0
       trap 'exit 0' TERM
       while :; do sleep 1; done ;;
  *) exit 9 ;;
esac
""",
            }
            for name, body in files.items():
                file = root / name
                file.write_text(body)
                file.chmod(0o755)
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"],
                       NQM_HARDWARE_APPROVED="1", NQM_INTERFACE="fake0", SCENARIO=scenario)
            return subprocess.run(["sh", SCRIPT, root / "fake-agent"], env=env,
                                  capture_output=True, timeout=25).returncode

    def test_doctor_error_propagates(self):
        self.assertEqual(self.probe("doctor"), 7)

    def test_early_clean_exit_fails(self):
        self.assertNotEqual(self.probe("early"), 0)

    def test_shutdown_succeeds(self):
        self.assertEqual(self.probe("normal"), 0)
