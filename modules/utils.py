import logging
import re
import shutil
import tempfile
import traceback
import zipfile
from collections.abc import Generator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path

import gnupg
import requests
import requests_cache
from tqdm import tqdm


def logging_critical_exception(msg, *args, **kwargs):
    """
    Log a critical exception with traceback information.

    Args:
        msg (str): The error message to be logged.
        *args: Variable length argument list to be passed to the logging.critical method.
        **kwargs: Keyword arguments to be passed to the logging.critical method.
    """
    logging.critical(f"{msg}\n{traceback.format_exc()}", *args, **kwargs)


def https_session(*, cached: bool = False) -> requests.Session:
    """Reject cleartext requests, including redirects from HTTPS."""
    session = requests_cache.CachedSession(backend="memory") if cached else requests.Session()
    session.adapters.pop("http://").close()
    return session


@contextmanager
def temporary_keyring():
    with tempfile.TemporaryDirectory(prefix="sisou-gpg-") as directory:
        try:
            gpg = gnupg.GPG(gnupghome=directory, options=["--no-auto-key-retrieve"])
        except OSError as exc:
            raise RuntimeError("GnuPG is required to verify this download.") from exc
        yield gpg


@contextmanager
def verification_keyring(public_key: str | bytes):
    if not public_key:
        raise ValueError("The publisher's public key is missing.")
    with temporary_keyring() as gpg:
        if not gpg.import_keys(public_key).count:
            raise ValueError("Public key could not be imported.")
        yield gpg


def pgp_check(file_path: Path, signature: str | bytes, public_key: str | bytes) -> bool:
    """Verify a detached signature using only the supplied publisher keys."""
    if isinstance(signature, str):
        signature = signature.encode()
    with verification_keyring(public_key) as gpg:
        return gpg.verify_file(BytesIO(signature), str(file_path)).valid


def verified_pgp_message(signed_message: bytes, public_key: str | bytes) -> bytes:
    """Return only the cleartext emitted by GnuPG for a valid signed message."""
    with verification_keyring(public_key) as gpg:
        result = gpg.decrypt(signed_message)
        if result.returncode != 0 or not result.valid:
            raise ValueError("Invalid OpenPGP signature on the checksum manifest.")
        return result.data


def pgp_receive_key(key_id: str, keyserver: str) -> bytes:
    """Fetch and export the configured publisher key from an isolated keyring."""
    server = f"hkps://{keyserver}"
    with temporary_keyring() as gpg:
        gpg.recv_keys(server, key_id)
        key = gpg.export_keys(key_id)
        if not key:
            raise ValueError(f"Public key {key_id} could not be retrieved from {server}.")
        return key.encode("utf-8")


def parse_hash(hashes: str, match_regex: str, hash_position_in_line: int):
    """Parse a list of hashes and extract a specific hash based on matching strings.

    Args:
        hashes (str): A string containing a list of hashes.
        match_strings_in_line (list[str]): List of strings that must be present in the line to consider it.
        hash_position_in_line (int): The position of the desired hash in each line.

    Returns:
        The extracted hash value.
    """
    logging.debug(
        f"[parse_hash] Parsing hashes with match strings `{match_regex}` "
        f"and hash position {hash_position_in_line} in those hashes:\n{hashes}"
    )
    hash = next(
        line.split()[hash_position_in_line] for line in hashes.strip().splitlines() if re.search(match_regex, line)
    )
    logging.debug(f"[parse_hash] Extracted hash: `{hash}`")
    return hash


def download_file(url: str, local_file: Path, progress_bar: bool = True) -> None:
    """
    Download a file from a given URL and save it to the local file system,
    resuming a previously interrupted download when the server supports it.

    Args:
        url (str): The URL of the file to download.
        local_file (Path): The path where the downloaded file will be saved on the local file system.
        progress_bar (bool): Whether to show a progress bar during the download (default: True).

    Returns:
        None
    """
    part_file = local_file.with_suffix(".part")

    initial_pos = part_file.stat().st_size if part_file.exists() else 0
    headers = {"Range": f"bytes={initial_pos}-"} if initial_pos else {}

    logging.debug(
        f"[download_file] Downloading {url} to {part_file.resolve()}"
        + (f" (resuming from {initial_pos} bytes)" if initial_pos else "")
    )

    try:
        with (
            https_session() as session,
            session.get(url, stream=True, headers=headers, timeout=30) as r,
        ):
            if initial_pos and r.status_code == 416:
                part_file.rename(local_file)
                return

            resumed = bool(initial_pos) and r.status_code == 206
            if not resumed:
                logging.debug("[download_file] Server did not allow us to resume, restarting download from scratch")
                initial_pos = 0

            r.raise_for_status()

            # On a 206 response, Content-Length is only the remaining data
            remaining_size = int(r.headers.get("content-length", 0))
            total_size = initial_pos + remaining_size

            mode = "ab" if resumed else "wb"
            with open(part_file, mode) as f:
                if progress_bar:
                    with tqdm(
                        total=total_size,
                        initial=initial_pos,
                        unit="B",
                        desc=part_file.name,
                        unit_scale=True,
                    ) as pbar:
                        for chunk in r.iter_content(chunk_size=1024):
                            if chunk:
                                f.write(chunk)
                                pbar.update(len(chunk))
                else:
                    shutil.copyfileobj(r.raw, f)
    except requests.exceptions.RequestException:
        logging.exception(f"Failed to download {url} to {part_file.resolve()}")
        raise
    except KeyboardInterrupt:
        logging.info(f"Download of {url} to {part_file.resolve()} was cancelled")
        if part_file.exists():
            part_file.unlink()
        raise

    part_file.rename(local_file)


@contextmanager
def extract_matching_zip_file(zip_path: Path, pattern: str) -> Generator[Path]:
    """
    Context manager that extracts a single file from a ZIP archive if its name matches
    a given regex pattern, using a temporary directory for extraction.

    Args:
        zip_path (Path): Path to the ZIP archive.
        pattern (str): Regex pattern to match against filenames in the archive.

    Yields:
        Path: Path to the extracted file inside the temporary directory.

    Example:
        with extract_matching_file(Path("archive.zip"), r"\\.iso$") as extracted:
            print(f"Extracted to: {extracted}")
    """
    regex = re.compile(pattern)

    with tempfile.TemporaryDirectory(prefix=f"sisou_{zip_path.name}_") as tmp_dir:
        tmp_path = Path(tmp_dir)

        with zipfile.ZipFile(zip_path, "r") as z:
            for name in z.namelist():
                if regex.search(name):
                    extracted_path = Path(z.extract(name, path=tmp_path))
                    yield extracted_path
                    break
            else:
                return


def download_file_to_tmp(url) -> Path:
    with https_session() as session:
        r = session.get(url, timeout=30)
        r.raise_for_status()

    sig_file = tempfile.NamedTemporaryFile(delete=False, prefix="sisou_", mode="wb")  # noqa: SIM115
    sig_file.write(r.content)
    sig_file.flush()
    sig_file.close()

    return Path(tempfile.gettempdir()) / sig_file.name


def format_size(bytes: int) -> str:
    """Format a file size in bytes into a human-readable string with appropriate units."""
    size: float = bytes
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"
