import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from modules.Checksum import BLAKE3Sum, verify_sha256_manifest
from modules.exceptions import NoMirrorsError
from modules.ISOPath import ISOPath
from modules.mirrors.GenericMirror import GenericMirror
from modules.updaters.GenericUpdater import GenericUpdater
from modules.utils import https_session, pgp_check, verified_pgp_message
from modules.Version import Version


class ChecksumTests(unittest.TestCase):
    def test_blake3_checks_file_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "image.iso"
            file.write_bytes(b"abc")
            checksum = BLAKE3Sum("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
            self.assertTrue(checksum.verify_file(file))
            file.write_bytes(b"changed")
            self.assertFalse(checksum.verify_file(file))

    def test_empty_checksum_list_fails(self):
        self.assertFalse(GenericMirror.checksum_file(None, Path("image.iso"), []))

    def test_manifest_binds_digest_to_exact_published_filename(self):
        content = b"example image"
        sha256 = hashlib.sha256(content).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "local-name.download"
            file.write_bytes(content)
            for record in (f"{sha256} *publisher.iso", f"SHA256 (publisher.iso) = {sha256}"):
                with self.subTest(record=record):
                    self.assertTrue(verify_sha256_manifest(file, "publisher.iso", record.encode()))
                    self.assertFalse(verify_sha256_manifest(file, "other.iso", record.encode()))
            conflicting_hash = "0" * 64
            conflict = f"{sha256}  publisher.iso\n{conflicting_hash}  publisher.iso"
            self.assertFalse(verify_sha256_manifest(file, "publisher.iso", conflict.encode()))
            file.write_bytes(b"changed")
            self.assertFalse(verify_sha256_manifest(file, "publisher.iso", f"{sha256}  publisher.iso".encode()))


class TransportTests(unittest.TestCase):
    def test_http_and_https_downgrade_are_rejected(self):
        for cached in (False, True):
            with self.subTest(cached=cached), https_session(cached=cached) as session:
                with self.assertRaises(requests.exceptions.InvalidSchema):
                    session.get("http://example.invalid/image.iso")

                redirect = requests.Response()
                redirect.status_code = 302
                redirect.headers["Location"] = "http://example.invalid/image.iso"
                redirect.url = "https://example.invalid/image.iso"
                redirect._content = b""
                redirect.raw = Mock(_original_response=None)
                redirect.request = requests.Request("GET", redirect.url).prepare()
                with (
                    patch.object(session.get_adapter("https://example.invalid"), "send", return_value=redirect) as send,
                    self.assertRaises(requests.exceptions.InvalidSchema),
                ):
                    session.get(redirect.url)
                send.assert_called_once()


class SignatureTests(unittest.TestCase):
    def test_missing_gnupg_fails(self):
        with patch("modules.utils.gnupg.GPG", side_effect=OSError), self.assertRaisesRegex(RuntimeError, "GnuPG"):
            pgp_check(Path("image.iso"), b"signature", b"key")

    @unittest.skipUnless(shutil.which("gpg"), "GnuPG is required for this test")
    def test_detached_and_clear_signed_manifests(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "SHA256SUMS"
            contents = f"{'a' * 64}  image.iso\n".encode()
            manifest.write_bytes(contents)
            keyring = Path(directory) / "keys"
            keyring.mkdir(mode=0o700)
            command = [
                "gpg",
                "--homedir",
                str(keyring),
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ]

            def gpg(*args: str) -> bytes:
                return subprocess.check_output([*command, *args], stderr=subprocess.DEVNULL)  # noqa: S603

            gpg("--quick-generate-key", "SISOU signing test <test@example.invalid>", "ed25519", "sign", "1d")
            public_key = gpg("--armor", "--export")
            detached = gpg("--armor", "--output", "-", "--detach-sign", str(manifest))
            signed = gpg("--armor", "--output", "-", "--clearsign", str(manifest))
            self.assertTrue(pgp_check(manifest, detached, public_key))
            self.assertEqual(verified_pgp_message(signed, public_key), contents)

            manifest.write_bytes(b"Modified manifest")
            self.assertFalse(pgp_check(manifest, detached, public_key))
            with self.assertRaisesRegex(ValueError, "Invalid OpenPGP signature"):
                verified_pgp_message(signed.replace(b"image.iso", b"other.iso"), public_key)


class UpdateTests(unittest.TestCase):
    def test_publish_only_after_verification_and_keep_partial_for_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mirror_mgr = Mock()
            mirror_mgr.current_mirror.VersionClass = Version
            mirror_mgr.current_mirror.version_separator = "."
            mirror_mgr.current_mirror.version = Version("2")
            updater = GenericUpdater(ISOPath(str(root / "image-[[VER]]")), mirror_mgr)
            previous = root / "image-1.iso"
            destination = root / "image-2.iso"
            previous.write_bytes(b"previous")
            destination.write_bytes(b"existing destination")

            def interrupted(staged: Path) -> None:
                self.assertTrue((root / ".sisou" / ".ventoyignore").is_file())
                staged.write_bytes(b"unverified")
                staged.with_suffix(".part").write_bytes(b"partial")
                self.assertEqual(destination.read_bytes(), b"existing destination")
                raise NoMirrorsError("Verification failed")

            mirror_mgr.attempt_download.side_effect = interrupted
            with self.assertRaises(RuntimeError):
                updater.install_latest_version()
            self.assertEqual(previous.read_bytes(), b"previous")
            self.assertEqual(destination.read_bytes(), b"existing destination")

            def succeeded(staged: Path) -> None:
                self.assertFalse(staged.exists())
                self.assertEqual(staged.with_suffix(".part").read_bytes(), b"partial")
                staged.write_bytes(b"verified image")

            mirror_mgr.attempt_download.side_effect = succeeded
            updater.install_latest_version()
            self.assertEqual(destination.read_bytes(), b"verified image")
            self.assertFalse(previous.exists())


if __name__ == "__main__":
    unittest.main()
