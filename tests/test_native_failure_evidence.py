"""First-party tests for ciphertext-only private diagnostic archival."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "native_failure_evidence.py"


class NativeFailureEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.logs = self.root / "las-native.testing123"
        self.logs.mkdir(mode=0o700)
        self.proof = "a" * 64
        self.cert = self.root / "recipient.pem"
        self.key = self.root / "recipient.key"
        result = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                                 "-nodes", "-days", "2", "-subj", "/CN=Native Failure Recipient",
                                 "-keyout", str(self.key), "-out", str(self.cert)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, result.stderr)
        der = subprocess.check_output(["openssl", "x509", "-in", str(self.cert), "-outform", "DER"])
        self.fingerprint = hashlib.sha256(der).hexdigest()
        self.output = self.root / "native-failure.cms"

    def run_pack(self, **overrides):
        env = os.environ.copy()
        env.update({"LAS_NATIVE_RECIPIENT_PEM": self.cert.read_text(),
                    "LAS_NATIVE_RECIPIENT_SHA256": self.fingerprint})
        env.update(overrides.pop("env", {}))
        command = [sys.executable, "-I", "-B", str(SCRIPT),
                   "--logs-dir", str(self.logs), "--runner-temp", str(self.root),
                   "--source-proof", overrides.pop("proof", self.proof),
                   "--output", str(self.output)]
        self.assertFalse(overrides)
        return subprocess.run(command, capture_output=True, text=True, env=env)

    def test_real_encrypted_bundle_recovers_exact_logs_and_bound_proof(self):
        raw = b"secret file/test path and first error, must never be public\n" * 3
        (self.logs / "TEST_default.log").write_bytes(raw)
        (self.logs / "CLIPPY.log").write_bytes(b"private clippy diagnostic\n")
        result = self.run_pack()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("LAS_NATIVE_ENCRYPTED_DIAGNOSTIC=READY", result.stdout)
        self.assertNotIn("secret file", result.stdout + result.stderr)
        cipher = self.output.read_bytes()
        self.assertNotIn(b"secret file", cipher)
        recovered = subprocess.check_output(["openssl", "cms", "-decrypt", "-inform", "DER",
                                            "-in", str(self.output), "-recip", str(self.cert),
                                            "-inkey", str(self.key)])
        with tarfile.open(fileobj=io.BytesIO(recovered), mode="r:gz") as archive:
            files = archive.getnames()
            self.assertEqual(files, ["receipt.json", "CLIPPY.log", "TEST_default.log"])
            receipt = json.loads(archive.extractfile("receipt.json").read())
            self.assertEqual(receipt["source_proof"], self.proof)
            self.assertEqual(receipt["sha256"]["TEST_default.log"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(archive.extractfile("TEST_default.log").read(), raw)
        self.assertEqual(sorted(x.name for x in self.root.glob(".native-evidence-*")), [])

    def test_unexpected_failure_cannot_emit_private_python_trace(self):
        import contextlib
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("failure_evidence", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        args = ["native_failure_evidence.py", "--logs-dir", str(self.logs),
                "--runner-temp", str(self.root), "--source-proof", self.proof,
                "--output", str(self.output)]
        stream = io.StringIO()
        with mock.patch.object(sys, "argv", args), mock.patch.object(
                module, "pack_encrypt", side_effect=RuntimeError("PRIVATE_SOURCE_OR_SECRET")):
            with contextlib.redirect_stderr(stream):
                self.assertEqual(module.main(), 2)
        self.assertNotIn("PRIVATE_SOURCE_OR_SECRET", stream.getvalue())

    def test_rejects_wrong_recipient_key_binding(self):
        (self.logs / "TEST_default.log").write_text("private stacktrace")
        result = self.run_pack(env={"LAS_NATIVE_RECIPIENT_SHA256": "0" * 64})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())
        self.assertNotIn("private stacktrace", result.stdout + result.stderr)

    def test_rejects_unrecoverable_missing_recipient(self):
        (self.logs / "CHECK.log").write_text("private failure text")
        result = self.run_pack(env={"LAS_NATIVE_RECIPIENT_PEM": ""})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_rejects_symlinked_log_and_never_reads_private_other_tree(self):
        private = self.root / "other-private.log"
        private.write_text("must never be collected")
        (self.logs / "CLIPPY.log").symlink_to(private)
        result = self.run_pack()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())
        self.assertNotIn("must never", result.stdout + result.stderr)

    def test_rejects_hardlinked_log(self):
        private = self.root / "other-private.log"
        private.write_text("protected")
        os.link(private, self.logs / "CLIPPY.log")
        result = self.run_pack()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_rejects_unexpected_output_preexistence(self):
        (self.logs / "FORMAT.log").write_text("private diff")
        self.output.write_bytes(b"do not clobber")
        result = self.run_pack()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"do not clobber")

    def test_rejects_source_proof_missing_or_not_sha256(self):
        (self.logs / "FORMAT.log").write_text("private diff")
        result = self.run_pack(proof="not-a-hash")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_rejects_log_directory_outside_runner_temp(self):
        (self.logs / "FORMAT.log").write_text("private diff")
        other = self.root / "elsewhere"
        other.mkdir()
        self.logs = other
        result = self.run_pack()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())


    def test_rejects_log_directory_rebinding_after_validation(self):
        # The untrusted log path must designate the same private directory
        # *at open time*. An attacker can replace that directory between the
        # initial lstat and the open; path-only O_NOFOLLOW does not detect it.
        import importlib.util
        from unittest import mock

        (self.logs / "TEST_default.log").write_bytes(b"original private phase output")
        spec = importlib.util.spec_from_file_location("native_failure_evidence", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        actual_open_logs = module._open_logs
        replaced = []

        def swap_after_preflight(*args, **kwargs):
            original = self.root / "retained-original-log-directory"
            self.logs.rename(original)
            self.logs.mkdir(mode=0o700)
            (self.logs / "TEST_default.log").write_bytes(b"attacker-substituted phase")
            replaced.append(original)
            return actual_open_logs(*args, **kwargs)

        with mock.patch.object(module, "_open_logs", side_effect=swap_after_preflight):
            with self.assertRaises(module.Refusal):
                module.pack_encrypt(
                    self.logs, self.root, self.output, self.proof,
                    self.cert.read_text(), self.fingerprint,
                )
        self.assertEqual(len(replaced), 1)
        self.assertFalse(self.output.exists())


    def test_root_spool_encrypts_and_prevents_untrusted_runner_mutation(self):
        """Actual root-created owner spool must remain readable but not replaceable by runner UID."""
        if os.geteuid() != 0:
            self.skipTest("privileged Linux spool control runs under sudo in the synthetic workflow")
        import importlib.util
        import shutil
        import stat

        spec = importlib.util.spec_from_file_location("native_failure_evidence", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = b"PRIVATE FIRST ERROR ONLY INSIDE CMS\n"
        (self.logs / "CLIPPY.log").write_bytes(original)
        path = None
        try:
            path, digest = module.pack_encrypt_protected(
                self.logs, self.root, self.proof,
                self.cert.read_text(), self.fingerprint,
            )
            self.assertEqual(path.parent.parent, Path("/var/tmp"))
            self.assertEqual(path.name, "native.cms")
            self.assertEqual(path.stat().st_uid, 0)
            self.assertEqual(path.parent.stat().st_uid, 0)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o755)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
            recovered = subprocess.check_output([
                "openssl", "cms", "-decrypt", "-inform", "DER",
                "-in", str(path), "-recip", str(self.cert), "-inkey", str(self.key)
            ])
            with tarfile.open(fileobj=io.BytesIO(recovered), mode="r:gz") as archive:
                self.assertEqual(archive.extractfile("CLIPPY.log").read(), original)

            # The public uploader shares the unprivileged runner's UID.
            # It must READ ciphertext; a concurrent same-UID process may not
            # rewrite, unlink or path-swap it after the helper reports SHA.
            script = """
import os, sys
from pathlib import Path
path = Path(sys.argv[1])
assert path.read_bytes()
assert path.is_file()
# upload-artifact glob traversal needs directory listing, not only search.
assert [child.name for child in path.parent.iterdir()] == ["native.cms"]
denied = 0
for work in (lambda: path.open("r+b"),
             lambda: path.unlink(),
             lambda: path.parent.rename(path.parent.with_name("stolen-spool"))):
    try:
        value = work()
        if hasattr(value, "close"):
            value.close()
    except PermissionError:
        denied += 1
print("UNTRUSTED_RUNNER_MUTATIONS_DENIED=" + str(denied))
assert denied == 3
"""
            def drop_runner_privileges():
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)
            child = subprocess.run(
                [sys.executable, "-c", script, str(path)],
                preexec_fn=drop_runner_privileges,
                capture_output=True, text=True,
            )
            self.assertEqual(child.returncode, 0, child.stdout + child.stderr)
            self.assertIn("UNTRUSTED_RUNNER_MUTATIONS_DENIED=3", child.stdout)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        finally:
            if path is not None and path.parent.is_dir():
                shutil.rmtree(path.parent)


    def test_root_spool_accepts_real_unprivileged_runner_owned_source_logs(self):
        """Privileged encryption may read but must not re-own the existing runner logs."""
        if os.geteuid() != 0:
            self.skipTest("separate runner UID fixture requires privilege")
        import importlib.util
        import shutil

        spec = importlib.util.spec_from_file_location("native_failure_evidence", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        runner = Path(tempfile.mkdtemp(prefix="ef-native-test-runner-", dir="/var/tmp"))
        sealed = None
        try:
            logs = runner / "las-native.testing42"
            logs.mkdir(mode=0o700)
            raw = logs / "TEST_default.log"
            raw.write_bytes(b"real unprivileged runner private assertion\n")
            os.chown(raw, 65534, 65534)
            os.chown(logs, 65534, 65534)
            os.chown(runner, 65534, 65534)
            os.chmod(runner, 0o700)
            os.chmod(logs, 0o700)
            sealed, digest = module.pack_encrypt_protected(
                logs, runner, self.proof, self.cert.read_text(), self.fingerprint)
            self.assertEqual(hashlib.sha256(sealed.read_bytes()).hexdigest(), digest)
            recovered = subprocess.check_output([
                "openssl", "cms", "-decrypt", "-inform", "DER",
                "-in", str(sealed), "-recip", str(self.cert), "-inkey", str(self.key)])
            with tarfile.open(fileobj=io.BytesIO(recovered), mode="r:gz") as archive:
                self.assertEqual(archive.extractfile("TEST_default.log").read(),
                                 b"real unprivileged runner private assertion\n")
            self.assertEqual(raw.stat().st_uid, 65534)
        finally:
            if sealed is not None and sealed.parent.is_dir():
                shutil.rmtree(sealed.parent)
            shutil.rmtree(runner)


    def test_root_spool_cli_reports_only_protected_path_and_digest(self):
        """The real workflow can pass the helper's root-owned ciphertext path, not a runner-writable alias."""
        if os.geteuid() != 0:
            self.skipTest("privileged Linux spool control runs under sudo")
        import shutil

        (self.logs / "FORMAT.log").write_bytes(b"CONFIDENTIAL RUSTFMT DIFF\n")
        env = os.environ.copy()
        env["LAS_NATIVE_RECIPIENT_PEM"] = self.cert.read_text()
        env["LAS_NATIVE_RECIPIENT_SHA256"] = self.fingerprint
        out = subprocess.run([
            sys.executable, "-I", "-B", str(SCRIPT),
            "--logs-dir", str(self.logs),
            "--runner-temp", str(self.root),
            "--source-proof", self.proof,
            "--protected-spool",
        ], env=env, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertNotIn("CONFIDENTIAL RUSTFMT", out.stdout + out.stderr)
        rows = dict(line.split("=", 1) for line in out.stdout.splitlines())
        self.assertEqual(set(rows), {
            "LAS_NATIVE_ENCRYPTED_DIAGNOSTIC",
            "LAS_NATIVE_ENCRYPTED_DIAGNOSTIC_SHA256",
            "LAS_NATIVE_ENCRYPTED_DIAGNOSTIC_PATH"})
        self.assertEqual(rows["LAS_NATIVE_ENCRYPTED_DIAGNOSTIC"], "READY")
        path = Path(rows["LAS_NATIVE_ENCRYPTED_DIAGNOSTIC_PATH"])
        try:
            self.assertEqual(path.parent.parent, Path("/var/tmp"))
            self.assertEqual(path.name, "native.cms")
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(),
                rows["LAS_NATIVE_ENCRYPTED_DIAGNOSTIC_SHA256"])
        finally:
            if path.parent.is_dir():
                shutil.rmtree(path.parent)


if __name__ == "__main__":
    unittest.main()
