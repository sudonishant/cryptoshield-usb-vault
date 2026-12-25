import os
import json
import stat
import struct
import uuid
import shutil
import tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.backends import default_backend

CHUNK_MAGIC = b"CSENC1"
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MB
DEFAULT_KDF = "scrypt"
DEFAULT_PBKDF2_ITERATIONS = 600_000
DEFAULT_SCRYPT_N = 2 ** 16  # 64 MiB memory cost
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
MIN_PASSPHRASE_LENGTH = 12
_COMMON_WEAK_SECRETS = frozenset({
    "0000", "1111", "1234", "123456", "12345678", "1234567890",
    "password", "password123", "password1234", "qwerty123456",
    "admin1234567", "letmein12345", "cryptoshield",
})


def validate_passphrase(secret: str) -> tuple[bool, str]:
    """Validates passphrase strength for new vaults."""
    if not isinstance(secret, str):
        return False, "Passphrase must be text."
    stripped = secret.strip()
    if len(stripped) < MIN_PASSPHRASE_LENGTH:
        return (
            False,
            f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters "
            "(short numeric PINs allow rapid offline guessing if the USB is copied).",
        )
    if stripped.lower() in _COMMON_WEAK_SECRETS:
        return False, "Passphrase is too common. Choose a stronger passphrase."
    if len(set(stripped)) < 4:
        return False, "Passphrase is too repetitive. Use at least 4 distinct characters."
    if stripped.isdigit() and (
        stripped in "01234567890123456789" or stripped in "98765432109876543210"
    ):
        return False, "Sequential numeric PINs are too weak. Choose a stronger passphrase."
    return True, "OK"


class USBEncryptor:
    def __init__(
        self,
        iterations: int | None = None,
        kdf: str | None = None,
        scrypt_n: int = DEFAULT_SCRYPT_N,
        scrypt_r: int = DEFAULT_SCRYPT_R,
        scrypt_p: int = DEFAULT_SCRYPT_P,
    ):
        if iterations is not None:
            # Explicit iterations preserves backward compatibility (e.g., tests & legacy PBKDF2 vaults)
            self.kdf = kdf or "pbkdf2"
            self.iterations = iterations
        else:
            self.kdf = kdf or DEFAULT_KDF
            self.iterations = DEFAULT_PBKDF2_ITERATIONS
        self.scrypt_n = scrypt_n
        self.scrypt_r = scrypt_r
        self.scrypt_p = scrypt_p
        self.temp_dirs = []

    def _validate_regular_source(self, path: str, root_real: str | None = None, reject_hardlinks: bool = True) -> os.stat_result:
        """
        Validates via lstat that path is a regular, non-symlink file (and optionally
        not a hard link) whose resolved real path stays strictly inside root_real.
        """
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file: {path}")
        if reject_hardlinks and st.st_nlink > 1:
            raise ValueError(f"Refusing hard-linked file (st_nlink={st.st_nlink}): {path}")
        if root_real is not None:
            base_real = os.path.realpath(root_real)
            target_real = os.path.realpath(path)
            if os.path.commonpath([base_real, target_real]) != base_real or target_real == base_real:
                raise ValueError(f"Path escapes selected root: {path}")
        return st

    def _open_regular_nofollow(
        self,
        path: str,
        flags: int,
        expected_id: tuple[int, int] | None = None,
        reject_hardlinks: bool = True,
    ) -> int:
        """Opens a file without following symlinks and verifies its inode via fstat."""
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags | nofollow)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular file descriptor: {path}")
            if reject_hardlinks and st.st_nlink > 1:
                raise ValueError(f"Refusing hard-linked file descriptor (st_nlink={st.st_nlink}): {path}")
            if expected_id is not None and (st.st_dev, st.st_ino) != expected_id:
                raise ValueError(f"File identity changed (possible race/swap): {path}")
            return fd
        except Exception:
            os.close(fd)
            raise

    def _safe_join(self, base_dir: str, rel_path: str) -> str:
        """
        Safely resolves rel_path inside base_dir, blocking path traversal
        (absolute paths, '..' escapes, and symlink escapes).
        """
        if not rel_path or not isinstance(rel_path, str):
            raise ValueError("Relative path must be a non-empty string")
        normalized_rel = rel_path.replace("\\", "/")
        if os.path.isabs(rel_path) or normalized_rel.startswith("/"):
            raise ValueError(f"Absolute path not allowed: {rel_path}")
        base_real = os.path.realpath(base_dir)
        target_real = os.path.realpath(os.path.join(base_real, *normalized_rel.split("/")))
        if os.path.commonpath([base_real, target_real]) != base_real or target_real == base_real:
            raise ValueError(f"Path traversal detected: {rel_path}")
        return target_real

    def _safe_file_id_path(self, data_dir: str, file_id: str) -> str:
        """Validates that file_id resolves strictly inside data_dir."""
        if not file_id or "/" in file_id or "\\" in file_id or file_id in (".", ".."):
            raise ValueError(f"Invalid vault file ID: {file_id}")
        return self._safe_join(data_dir, file_id)

    def derive_key(
        self,
        secret: str,
        salt: bytes,
        kdf: str | None = None,
        iterations: int | None = None,
        scrypt_params: dict | None = None,
    ) -> bytes:
        """Derives a 256-bit AES key using memory-hard scrypt (default) or legacy PBKDF2."""
        active_kdf = (kdf or self.kdf).lower()
        secret_bytes = secret.encode("utf-8")
        if active_kdf == "scrypt":
            params = scrypt_params or {}
            n = int(params.get("n", self.scrypt_n))
            r = int(params.get("r", self.scrypt_r))
            p = int(params.get("p", self.scrypt_p))
            return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(secret_bytes)
        if active_kdf == "pbkdf2":
            iters = int(iterations if iterations is not None else self.iterations)
            return PBKDF2HMAC(
                algorithm=SHA256(),
                length=32,  # 256 bits
                salt=salt,
                iterations=iters,
                backend=default_backend(),
            ).derive(secret_bytes)
        raise ValueError(f"Unsupported KDF: {active_kdf}")

    def encrypt_data(self, data: bytes, key: bytes) -> bytes:
        """Encrypts data using AES-256-GCM and prepends a random 12-byte nonce."""
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        return nonce + ciphertext

    def decrypt_data(self, encrypted_data: bytes, key: bytes) -> bytes:
        """Decrypts data using AES-256-GCM (expects 12-byte nonce prepended)."""
        if len(encrypted_data) < 12:
            raise ValueError("Encrypted data is too short")
        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, None)

    def _encrypt_file_fd(self, src_fd: int, dst_path: str, key: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
        """Streams and encrypts an already-opened source file descriptor using AES-256-GCM."""
        aesgcm = AESGCM(key)
        total_size = 0
        chunk_index = 0
        dst_dir = os.path.dirname(dst_path) or "."
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".csenc_", dir=dst_dir)
        try:
            with os.fdopen(src_fd, "rb") as src, os.fdopen(tmp_fd, "wb") as dst:
                dst.write(CHUNK_MAGIC)
                current = src.read(chunk_size)
                while True:
                    next_chunk = src.read(chunk_size) if current else b""
                    is_final = len(next_chunk) == 0
                    total_size += len(current)
                    nonce = os.urandom(12)
                    aad = struct.pack(">QB", chunk_index, 1 if is_final else 0)
                    ciphertext = aesgcm.encrypt(nonce, current, aad)
                    record = nonce + ciphertext
                    dst.write(struct.pack(">I", len(record)))
                    dst.write(record)
                    chunk_index += 1
                    if is_final:
                        break
                    current = next_chunk
                dst.flush()
                os.fsync(dst.fileno())
            os.replace(tmp_path, dst_path)
            return total_size
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    def encrypt_file(self, src_path: str, dst_path: str, key: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
        """Streams and encrypts a file in fixed-size chunks using AES-256-GCM. Returns plaintext size."""
        self._validate_regular_source(src_path, root_real=None, reject_hardlinks=False)
        src_fd = self._open_regular_nofollow(src_path, os.O_RDONLY, reject_hardlinks=False)
        return self._encrypt_file_fd(src_fd, dst_path, key, chunk_size=chunk_size)

    def _encrypt_regular_file_strict(
        self,
        src_path: str,
        dst_path: str,
        key: bytes,
        root_real: str,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> tuple[int, tuple[int, int]]:
        """Strictly validates and encrypts a single-link regular file inside root_real without following symlinks."""
        lstat_res = self._validate_regular_source(src_path, root_real=root_real, reject_hardlinks=True)
        expected_id = (lstat_res.st_dev, lstat_res.st_ino)
        src_fd = self._open_regular_nofollow(
            src_path, os.O_RDONLY, expected_id=expected_id, reject_hardlinks=True
        )
        total_size = self._encrypt_file_fd(src_fd, dst_path, key, chunk_size=chunk_size)
        return total_size, expected_id

    def decrypt_file(self, src_path: str, dst_path: str, key: bytes) -> None:
        """Streams and decrypts a file encrypted with encrypt_file (or legacy single-blob format)."""
        aesgcm = AESGCM(key)
        with open(src_path, "rb") as src:
            magic = src.read(len(CHUNK_MAGIC))
            if magic != CHUNK_MAGIC:
                # Legacy single-blob format fallback
                src.seek(0)
                decrypted = self.decrypt_data(src.read(), key)
                with open(dst_path, "wb") as dst:
                    dst.write(decrypted)
                return

            chunk_index = 0
            saw_final = False
            with open(dst_path, "wb") as dst:
                while True:
                    len_bytes = src.read(4)
                    if not len_bytes:
                        break
                    if len(len_bytes) != 4:
                        raise ValueError("Corrupted encrypted file header")
                    (record_len,) = struct.unpack(">I", len_bytes)
                    if record_len < 12:
                        raise ValueError("Corrupted encrypted chunk length")
                    record = src.read(record_len)
                    if len(record) != record_len:
                        raise ValueError("Truncated encrypted chunk")
                    nonce = record[:12]
                    ciphertext = record[12:]
                    is_final = False
                    # Peek whether there is more data after this chunk
                    pos = src.tell()
                    more = len(src.read(1)) > 0
                    src.seek(pos)
                    is_final = not more
                    aad = struct.pack(">QB", chunk_index, 1 if is_final else 0)
                    plaintext = aesgcm.decrypt(nonce, ciphertext, aad)
                    dst.write(plaintext)
                    chunk_index += 1
                    if is_final:
                        saw_final = True
                        break
            if not saw_final:
                raise ValueError("Encrypted file is missing final chunk")

    def is_vault_initialized(self, usb_path: str) -> bool:
        """Checks if a secure vault is initialized on the USB drive."""
        meta_path = os.path.join(usb_path, ".secure_vault", "vault.meta")
        return os.path.exists(meta_path)

    def get_vault_label(self, usb_path: str) -> str:
        """Gets the vault label from the metadata."""
        meta_path = os.path.join(usb_path, ".secure_vault", "vault.meta")
        if os.path.exists(meta_path):
            try:
                with open(meta_path, "r") as f:
                    meta = json.load(f)
                return meta.get("label", "CryptoShield Vault")
            except Exception:
                pass
        return "CryptoShield Vault"

    def initialize_vault(self, usb_path: str, pin: str, label: str) -> bytes:
        """Initializes a new vault on the USB drive. Returns the derived key."""
        vault_dir = os.path.join(usb_path, ".secure_vault")
        data_dir = os.path.join(vault_dir, "data")
        os.makedirs(data_dir, exist_ok=True)

        salt = os.urandom(16)
        key = self.derive_key(pin, salt)

        # Write metadata (versioned KDF config)
        meta = {
            "version": 2 if self.kdf == "scrypt" else 1,
            "kdf": self.kdf,
            "salt": salt.hex(),
            "label": label,
        }
        if self.kdf == "scrypt":
            meta["scrypt_params"] = {
                "n": self.scrypt_n,
                "r": self.scrypt_r,
                "p": self.scrypt_p,
            }
        else:
            meta["iterations"] = self.iterations
        meta_path = os.path.join(vault_dir, "vault.meta")
        self._atomic_write_bytes(meta_path, json.dumps(meta).encode("utf-8"))

        # Write empty index
        index_data = {"files": {}, "label": label}
        encrypted_index = self.encrypt_data(json.dumps(index_data).encode("utf-8"), key)
        index_path = os.path.join(vault_dir, "index.enc")
        self._atomic_write_bytes(index_path, encrypted_index)

        # On Windows, try to hide the directory
        if os.name == 'nt':
            import subprocess
            subprocess.run(["attrib", "+H", vault_dir], capture_output=True)

        # Copy launcher binary/script if available
        try:
            app_dir = os.path.dirname(os.path.abspath(__file__))
            launcher_src = os.path.join(app_dir, "dist", "Unlock")
            if os.path.exists(launcher_src):
                shutil.copy2(launcher_src, os.path.join(usb_path, "Unlock"))
                try:
                    os.chmod(os.path.join(usb_path, "Unlock"), 0o755)
                except Exception:
                    pass
            else:
                shell_launcher = os.path.join(app_dir, "Unlock.sh")
                if os.path.exists(shell_launcher):
                    shutil.copy2(shell_launcher, os.path.join(usb_path, "Unlock.sh"))
                    try:
                        os.chmod(os.path.join(usb_path, "Unlock.sh"), 0o755)
                    except Exception:
                        pass
        except Exception as e:
            print(f"Failed to copy launcher to USB root: {e}")

        return key

    def _atomic_write_bytes(self, target_path: str, payload: bytes) -> None:
        """Atomically writes and fsyncs payload to target_path."""
        parent = os.path.dirname(target_path) or "."
        fd, tmp_path = tempfile.mkstemp(prefix=".cstmp_", dir=parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, target_path)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    def get_vault_key(self, usb_path: str, pin: str) -> bytes:
        """Derives and returns the vault key from passphrase/PIN if correct, else raises exception."""
        meta_path = os.path.join(usb_path, ".secure_vault", "vault.meta")
        if not os.path.exists(meta_path):
            raise FileNotFoundError("Vault metadata not found")

        with open(meta_path, "r") as f:
            meta = json.load(f)

        salt = bytes.fromhex(meta["salt"])
        kdf_name = meta.get("kdf", "pbkdf2")
        if kdf_name == "scrypt":
            key = self.derive_key(pin, salt, kdf="scrypt", scrypt_params=meta.get("scrypt_params"))
        else:
            iterations = meta.get("iterations", self.iterations)
            key = self.derive_key(pin, salt, kdf="pbkdf2", iterations=iterations)

        # Verify key by trying to decrypt index
        index_path = os.path.join(usb_path, ".secure_vault", "index.enc")
        if os.path.exists(index_path):
            with open(index_path, "rb") as f:
                encrypted_index = f.read()
            # This will raise an InvalidTag error if the key is incorrect
            self.decrypt_data(encrypted_index, key)

        return key

    def load_index(self, usb_path: str, key: bytes) -> dict:
        """Decrypts and loads the vault index."""
        index_path = os.path.join(usb_path, ".secure_vault", "index.enc")
        if not os.path.exists(index_path):
            return {"files": {}}
        with open(index_path, "rb") as f:
            encrypted_index = f.read()
        decrypted = self.decrypt_data(encrypted_index, key)
        return json.loads(decrypted.decode("utf-8"))

    def save_index(self, usb_path: str, key: bytes, index: dict):
        """Encrypts and atomically saves the vault index."""
        index_path = os.path.join(usb_path, ".secure_vault", "index.enc")
        encrypted = self.encrypt_data(json.dumps(index).encode("utf-8"), key)
        self._atomic_write_bytes(index_path, encrypted)

    def secure_shred(
        self,
        path: str,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        expected_id: tuple[int, int] | None = None,
        reject_hardlinks: bool = True,
    ) -> bool:
        """
        Best-effort 3-pass overwrite and unlink on a verified regular, non-symlink file.
        Refuses symlinks, non-regular files, and (by default) hard links.
        Note: software overwriting cannot guarantee erasure on wear-leveled flash/SSD media.
        """
        try:
            self._validate_regular_source(path, root_real=None, reject_hardlinks=reject_hardlinks)
            fd = self._open_regular_nofollow(
                path,
                os.O_RDWR,
                expected_id=expected_id,
                reject_hardlinks=reject_hardlinks,
            )
        except (FileNotFoundError, ValueError, OSError):
            return False

        verified_id: tuple[int, int] | None = None
        try:
            st = os.fstat(fd)
            verified_id = (st.st_dev, st.st_ino)
            size = st.st_size
            for pass_num in range(3):
                os.lseek(fd, 0, os.SEEK_SET)
                remaining = size
                while remaining > 0:
                    to_write = min(chunk_size, remaining)
                    if pass_num == 0:
                        data = b"\x00" * to_write
                    elif pass_num == 1:
                        data = b"\xff" * to_write
                    else:
                        data = os.urandom(to_write)
                    view = memoryview(data)
                    while view:
                        written = os.write(fd, view)
                        view = view[written:]
                    remaining -= to_write
                os.fsync(fd)
            os.ftruncate(fd, 0)
            os.fsync(fd)
        except OSError:
            return False
        finally:
            os.close(fd)

        # Re-verify inode identity before removing directory entry to prevent path swap
        try:
            post_st = os.lstat(path)
            if stat.S_ISLNK(post_st.st_mode) or (post_st.st_dev, post_st.st_ino) != verified_id:
                return False
            os.remove(path)
            return True
        except OSError:
            return False

    def lock_drive(self, usb_path: str, pin: str, label: str) -> tuple[bool, str]:
        """
        Locks the USB drive. Encrypts all regular, non-symlink, single-link files inside
        usb_path, durably persists index.enc, and only then removes verified source files.
        Fails closed if any unsafe entry (symlink, hard link, non-regular file) or error occurs.
        """
        try:
            usb_real = os.path.realpath(usb_path)
            if not os.path.isdir(usb_real) or os.path.islink(usb_path):
                return False, "Lock failed: target USB path must be a real directory (not a symlink)."

            # 1. Initialize vault if not done
            vault_dir = os.path.join(usb_real, ".secure_vault")
            data_dir = os.path.join(vault_dir, "data")
            if os.path.islink(vault_dir) or (os.path.exists(vault_dir) and not os.path.isdir(vault_dir)):
                return False, "Lock failed: .secure_vault is not a safe directory."
            if os.path.islink(data_dir) or (os.path.exists(data_dir) and not os.path.isdir(data_dir)):
                return False, "Lock failed: .secure_vault/data is not a safe directory."

            if not self.is_vault_initialized(usb_real):
                key = self.initialize_vault(usb_real, pin, label)
            else:
                key = self.get_vault_key(usb_real, pin)

            index = self.load_index(usb_real, key)

            # List of names of executable launchers to ignore
            launchers = {"Unlock", "Unlock.exe", "Unlock.sh", "build_binary.sh", "install_daemon.sh"}

            pending_shreds: list[tuple[str, tuple[int, int]]] = []
            rejected_entries: list[str] = []
            failed_entries: list[str] = []

            # 2. Scan and encrypt all safe regular files without following symlinks
            for root, dirs, files in os.walk(usb_real, followlinks=False):
                # Ignore .secure_vault folder
                rel_root = os.path.relpath(root, usb_real)
                if rel_root == ".secure_vault" or rel_root.startswith(".secure_vault" + os.sep):
                    dirs[:] = []
                    continue

                # Prune hidden directories and symlinked directories (record symlink dirs as rejected)
                safe_dirs = []
                for d in dirs:
                    if d.startswith("."):
                        continue
                    dir_path = os.path.join(root, d)
                    if os.path.islink(dir_path):
                        rejected_entries.append(f"{os.path.relpath(dir_path, usb_real)} (symlink directory)")
                        continue
                    safe_dirs.append(d)
                dirs[:] = safe_dirs

                for file in files:
                    if file in launchers:
                        continue

                    full_path = os.path.join(root, file)
                    rel_path = os.path.relpath(full_path, usb_real)

                    try:
                        file_id = str(uuid.uuid4())
                        dest_path = self._safe_file_id_path(data_dir, file_id)
                        file_size, source_id = self._encrypt_regular_file_strict(
                            full_path, dest_path, key, root_real=usb_real
                        )
                    except ValueError as e:
                        rejected_entries.append(f"{rel_path} ({e})")
                        continue
                    except Exception as e:
                        failed_entries.append(f"{rel_path} ({e})")
                        continue

                    index["files"][rel_path] = {
                        "id": file_id,
                        "size": file_size,
                    }
                    pending_shreds.append((full_path, source_id))

            # 3. Persist index durably BEFORE shredding any original file
            self.save_index(usb_real, key, index)

            # 4. Shred only the verified original inodes that were durably indexed
            shred_failures: list[str] = []
            for full_path, source_id in pending_shreds:
                if not self.secure_shred(full_path, expected_id=source_id, reject_hardlinks=True):
                    shred_failures.append(os.path.relpath(full_path, usb_real))

            # 5. Delete empty non-symlink folders (excluding .secure_vault)
            for root, dirs, files in os.walk(usb_real, topdown=False, followlinks=False):
                if os.path.islink(root):
                    continue
                rel_root = os.path.relpath(root, usb_real)
                if rel_root == ".secure_vault" or rel_root.startswith(".secure_vault" + os.sep):
                    continue
                if root == usb_real:
                    continue
                try:
                    if not os.listdir(root):
                        os.rmdir(root)
                except OSError:
                    pass

            if rejected_entries or failed_entries or shred_failures:
                parts = []
                if rejected_entries:
                    parts.append(f"rejected unsafe entries: {len(rejected_entries)}")
                if failed_entries:
                    parts.append(f"encryption failures: {len(failed_entries)}")
                if shred_failures:
                    parts.append(f"removal failures: {len(shred_failures)}")
                return False, f"Lock incomplete ({', '.join(parts)})."

            return True, "Lock successful."
        except Exception as e:
            return False, f"Lock failed: {e}"

    def add_file_to_vault(self, usb_path: str, key: bytes, local_src_path: str, relative_dest_path: str) -> bool:
        """Encrypts and adds a local file to the vault on the USB drive."""
        try:
            # Validate relative destination path to prevent traversal in index
            self._safe_join(usb_path, relative_dest_path)

            vault_dir = os.path.join(usb_path, ".secure_vault")
            data_dir = os.path.join(vault_dir, "data")

            file_id = str(uuid.uuid4())
            dest_path = os.path.join(data_dir, file_id)

            # Stream-encrypt and save
            file_size = self.encrypt_file(local_src_path, dest_path, key)

            # Update index
            index = self.load_index(usb_path, key)
            index["files"][relative_dest_path] = {
                "id": file_id,
                "size": file_size
            }
            self.save_index(usb_path, key, index)
            return True
        except Exception as e:
            print(f"Failed to add file to vault: {e}")
            return False

    def extract_file_from_vault(self, usb_path: str, key: bytes, file_id: str, local_dest_path: str) -> bool:
        """Decrypts a file from the vault to a local destination."""
        try:
            data_dir = os.path.join(usb_path, ".secure_vault", "data")
            encrypted_path = self._safe_file_id_path(data_dir, file_id)
            if not os.path.exists(encrypted_path):
                return False

            # Ensure parent directories exist
            parent_dir = os.path.dirname(local_dest_path)
            if parent_dir:
                os.makedirs(parent_dir, exist_ok=True)
            self.decrypt_file(encrypted_path, local_dest_path, key)
            return True
        except Exception as e:
            print(f"Failed to extract file: {e}")
            return False

    def delete_file_from_vault(self, usb_path: str, key: bytes, relative_path: str) -> bool:
        """Deletes a file from the vault index and shreds its encrypted chunk."""
        try:
            index = self.load_index(usb_path, key)
            if relative_path not in index["files"]:
                return False

            file_info = index["files"][relative_path]
            file_id = file_info["id"]

            # Shred the encrypted file
            data_dir = os.path.join(usb_path, ".secure_vault", "data")
            encrypted_path = self._safe_file_id_path(data_dir, file_id)
            self.secure_shred(encrypted_path)

            # Update index
            del index["files"][relative_path]
            self.save_index(usb_path, key, index)
            return True
        except Exception as e:
            print(f"Failed to delete file from vault: {e}")
            return False

    def decrypt_temp_file(self, usb_path: str, key: bytes, file_id: str, original_name: str) -> str:
        """Decrypts a file to a secure temporary directory and returns the path."""
        try:
            data_dir = os.path.join(usb_path, ".secure_vault", "data")
            encrypted_path = self._safe_file_id_path(data_dir, file_id)
            if not os.path.exists(encrypted_path):
                raise FileNotFoundError("Encrypted file not found")

            safe_name = os.path.basename(original_name) or "decrypted_file"
            temp_dir = tempfile.mkdtemp(prefix="cryptoshield_")
            self.temp_dirs.append(temp_dir)

            temp_file_path = self._safe_join(temp_dir, safe_name)
            self.decrypt_file(encrypted_path, temp_file_path, key)

            return temp_file_path
        except Exception as e:
            print(f"Temp decryption failed: {e}")
            raise

    def save_biometric_model(self, usb_path: str, key: bytes, model_src_path: str) -> None:
        """Encrypts and authenticates the biometric model onto the USB vault."""
        biometric_dest = os.path.join(usb_path, ".secure_vault", "biometric.dat")
        self.encrypt_file(model_src_path, biometric_dest, key)

    def load_biometric_model(self, usb_path: str, key: bytes, model_dest_path: str) -> bool:
        """Decrypts and verifies the biometric model from the USB vault. Returns False if absent."""
        biometric_src = os.path.join(usb_path, ".secure_vault", "biometric.dat")
        if not os.path.exists(biometric_src):
            return False
        self.decrypt_file(biometric_src, model_dest_path, key)
        return True

    def cleanup_temp_files(self):
        """Shreds and removes all temporary directories/files created during the session."""
        for temp_dir in self.temp_dirs:
            if os.path.exists(temp_dir):
                try:
                    for root, dirs, files in os.walk(temp_dir):
                        for file in files:
                            self.secure_shred(os.path.join(root, file))
                    shutil.rmtree(temp_dir)
                except Exception as e:
                    print(f"Failed to clean up temp dir {temp_dir}: {e}")
        self.temp_dirs = []

    def unprotect_drive(self, usb_path: str, pin: str) -> tuple[bool, str]:
        """
        Decrypts all vault contents back to their original paths on the USB root,
        shreds/deletes `.secure_vault` folder, and restores normal drive state.
        """
        try:
            if not self.is_vault_initialized(usb_path):
                return False, "Vault is not initialized on this drive."

            key = self.get_vault_key(usb_path, pin)
            index = self.load_index(usb_path, key)
            
            # 1. Decrypt all files back to USB root
            for rel_path, file_info in index["files"].items():
                file_id = file_info["id"]
                dest_path = self._safe_join(usb_path, rel_path)
                
                # Extract
                success = self.extract_file_from_vault(usb_path, key, file_id, dest_path)
                if not success:
                    return False, f"Failed to decrypt file: {rel_path}"

            # 2. Shred all encrypted chunks and index/metadata
            vault_dir = os.path.join(usb_path, ".secure_vault")
            for root, dirs, files in os.walk(vault_dir):
                for file in files:
                    self.secure_shred(os.path.join(root, file))
            
            # Delete directory tree
            shutil.rmtree(vault_dir)

            # Delete launcher files from USB root if they exist
            launchers = ["Unlock", "Unlock.exe", "Unlock.sh"]
            for launcher in launchers:
                launcher_path = os.path.join(usb_path, launcher)
                if os.path.exists(launcher_path):
                    try:
                        self.secure_shred(launcher_path)
                    except Exception:
                        try:
                            os.remove(launcher_path)
                        except Exception:
                            pass
            
            return True, "Vault successfully removed. USB is unprotected."
        except Exception as e:
            return False, f"Unprotect failed: {e}"
