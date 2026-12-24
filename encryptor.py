import os
import json
import struct
import uuid
import shutil
import tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.backends import default_backend

CHUNK_MAGIC = b"CSENC1"
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MB


class USBEncryptor:
    def __init__(self, iterations=100_000):
        self.iterations = iterations
        self.temp_dirs = []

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

    def derive_key(self, pin: str, salt: bytes) -> bytes:
        """Derives a strong 256-bit AES key from the numeric PIN using PBKDF2."""
        kdf = PBKDF2HMAC(
            algorithm=SHA256(),
            length=32, # 256 bits
            salt=salt,
            iterations=self.iterations,
            backend=default_backend()
        )
        return kdf.derive(pin.encode('utf-8'))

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

    def encrypt_file(self, src_path: str, dst_path: str, key: bytes, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
        """Streams and encrypts a file in fixed-size chunks using AES-256-GCM. Returns plaintext size."""
        aesgcm = AESGCM(key)
        total_size = 0
        chunk_index = 0
        with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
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
        return total_size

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

        # Write metadata
        meta = {
            "salt": salt.hex(),
            "iterations": self.iterations,
            "label": label
        }
        meta_path = os.path.join(vault_dir, "vault.meta")
        with open(meta_path, "w") as f:
            json.dump(meta, f)

        # Write empty index
        index_data = {"files": {}, "label": label}
        encrypted_index = self.encrypt_data(json.dumps(index_data).encode("utf-8"), key)
        index_path = os.path.join(vault_dir, "index.enc")
        with open(index_path, "wb") as f:
            f.write(encrypted_index)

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

    def get_vault_key(self, usb_path: str, pin: str) -> bytes:
        """Derives and returns the vault key from PIN if correct, else raises exception."""
        meta_path = os.path.join(usb_path, ".secure_vault", "vault.meta")
        if not os.path.exists(meta_path):
            raise FileNotFoundError("Vault metadata not found")

        with open(meta_path, "r") as f:
            meta = json.load(f)

        salt = bytes.fromhex(meta["salt"])
        iterations = meta.get("iterations", self.iterations)
        
        # Derive key
        kdf = PBKDF2HMAC(
            algorithm=SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
            backend=default_backend()
        )
        key = kdf.derive(pin.encode('utf-8'))
        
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
        """Encrypts and saves the vault index."""
        index_path = os.path.join(usb_path, ".secure_vault", "index.enc")
        encrypted = self.encrypt_data(json.dumps(index).encode("utf-8"), key)
        with open(index_path, "wb") as f:
            f.write(encrypted)

    def secure_shred(self, path: str, chunk_size: int = DEFAULT_CHUNK_SIZE):
        """Securely shreds a file using a 3-pass DoD 5220.22-M overwrite in fixed chunks before removal."""
        if os.path.exists(path) and os.path.isfile(path):
            try:
                size = os.path.getsize(path)
                with open(path, "r+b") as f:
                    for pass_num in range(3):
                        f.seek(0)
                        remaining = size
                        while remaining > 0:
                            to_write = min(chunk_size, remaining)
                            if pass_num == 0:
                                data = b'\x00' * to_write
                            elif pass_num == 1:
                                data = b'\xff' * to_write
                            else:
                                data = os.urandom(to_write)
                            f.write(data)
                            remaining -= to_write
                        f.flush()
                        os.fsync(f.fileno())
                with open(path, "r+b") as f:
                    f.truncate(0)
                os.remove(path)
            except Exception:
                try:
                    os.remove(path)
                except Exception:
                    pass

    def lock_drive(self, usb_path: str, pin: str, label: str) -> tuple[bool, str]:
        """
        Locks the USB drive. Encrypts all existing files on the drive,
        moves them to the hidden .secure_vault/data folder, and creates index.enc.
        """
        try:
            # 1. Initialize vault if not done
            if not self.is_vault_initialized(usb_path):
                key = self.initialize_vault(usb_path, pin, label)
            else:
                key = self.get_vault_key(usb_path, pin)

            index = self.load_index(usb_path, key)
            vault_dir = os.path.join(usb_path, ".secure_vault")
            data_dir = os.path.join(vault_dir, "data")
            
            # List of names of executable launchers to ignore
            launchers = ["Unlock", "Unlock.exe", "Unlock.sh", "build_binary.sh", "install_daemon.sh"]

            # 2. Scan and encrypt all files
            for root, dirs, files in os.walk(usb_path):
                # Ignore .secure_vault folder
                if ".secure_vault" in root.split(os.sep):
                    continue
                # Ignore hidden directories (starting with .)
                dirs[:] = [d for d in dirs if not d.startswith('.')]
                
                for file in files:
                    # Skip launchers
                    if file in launchers:
                        continue
                    
                    full_path = os.path.join(root, file)
                    rel_path = os.path.relpath(full_path, usb_path)
                    
                    # Generate a unique ID for this file
                    file_id = str(uuid.uuid4())
                    dest_path = os.path.join(data_dir, file_id)
                    
                    # Stream-encrypt file in chunks
                    file_size = self.encrypt_file(full_path, dest_path, key)

                    # Add to index
                    index["files"][rel_path] = {
                        "id": file_id,
                        "size": file_size
                    }
                    
                    # Shred original file
                    self.secure_shred(full_path)

            # 3. Save index
            self.save_index(usb_path, key, index)

            # 4. Delete empty folders (excluding .secure_vault)
            for root, dirs, files in os.walk(usb_path, topdown=False):
                if ".secure_vault" in root.split(os.sep):
                    continue
                if root == usb_path:
                    continue
                try:
                    if not os.listdir(root):
                        os.rmdir(root)
                except Exception:
                    pass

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
