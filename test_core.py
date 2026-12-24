import unittest
import os
import shutil
import tempfile
from encryptor import USBEncryptor

try:
    import numpy as np
    from face_auth import USBFaceAuth
    HAS_CV2 = True
except ImportError:
    HAS_CV2 = False

class TestContainerCryptography(unittest.TestCase):
    def setUp(self):
        self.encryptor = USBEncryptor(iterations=1000) # Fast KDF for testing
        self.temp_dir = tempfile.mkdtemp()
        self.pin = "123456"
        self.salt = b"CryptoShieldSalt"

    def tearDown(self):
        shutil.rmtree(self.temp_dir)
        self.encryptor.cleanup_temp_files()

    def test_key_derivation_determinism(self):
        """Confirms that key derivation is deterministic and distinct for different PINs."""
        key1 = self.encryptor.derive_key(self.pin, self.salt)
        key2 = self.encryptor.derive_key(self.pin, self.salt)
        key_diff = self.encryptor.derive_key("654321", self.salt)
        key_diff_salt = self.encryptor.derive_key(self.pin, b"DifferentSalt123")

        self.assertEqual(key1, key2)
        self.assertNotEqual(key1, key_diff)
        self.assertNotEqual(key1, key_diff_salt)
        self.assertEqual(len(key1), 32) # 256 bits key

    def test_encrypt_decrypt_data(self):
        """Tests GCM raw data encryption and decryption integrity."""
        key = self.encryptor.derive_key(self.pin, self.salt)
        secret_message = b"Top secret data chunk!"
        
        # Encrypt
        encrypted = self.encryptor.encrypt_data(secret_message, key)
        self.assertNotEqual(secret_message, encrypted)
        self.assertGreater(len(encrypted), 12) # Nonce (12 bytes) + ciphertext + tag
        
        # Decrypt
        decrypted = self.encryptor.decrypt_data(encrypted, key)
        self.assertEqual(secret_message, decrypted)

        # Decrypt with wrong key should fail
        wrong_key = self.encryptor.derive_key("wrongpin", self.salt)
        with self.assertRaises(Exception):
            self.encryptor.decrypt_data(encrypted, wrong_key)

    def test_vault_lifecycle(self):
        """Tests complete vault setup, file insertion, index mapping, decryption and unprotect flows."""
        # 1. Initialize vault
        key = self.encryptor.initialize_vault(self.temp_dir, self.pin, "TestVault")
        self.assertTrue(self.encryptor.is_vault_initialized(self.temp_dir))
        self.assertEqual(self.encryptor.get_vault_label(self.temp_dir), "TestVault")

        # 2. Add files to vault
        local_src_file = os.path.join(self.temp_dir, "test_doc.txt")
        file_content = b"This is some confidential information inside the vault."
        with open(local_src_file, "wb") as f:
            f.write(file_content)

        vault_rel_path = "documents/test_doc.txt"
        success = self.encryptor.add_file_to_vault(self.temp_dir, key, local_src_file, vault_rel_path)
        self.assertTrue(success)

        # Verify file is added to index and original isn't touched (add_file_to_vault doesn't delete src)
        index = self.encryptor.load_index(self.temp_dir, key)
        self.assertIn(vault_rel_path, index["files"])
        file_id = index["files"][vault_rel_path]["id"]
        self.assertEqual(index["files"][vault_rel_path]["size"], len(file_content))

        # Verify encrypted file exists in .secure_vault/data
        enc_file_path = os.path.join(self.temp_dir, ".secure_vault", "data", file_id)
        self.assertTrue(os.path.exists(enc_file_path))

        # 3. Extract file from vault
        extracted_path = os.path.join(self.temp_dir, "extracted_doc.txt")
        success_extract = self.encryptor.extract_file_from_vault(self.temp_dir, key, file_id, extracted_path)
        self.assertTrue(success_extract)
        
        with open(extracted_path, "rb") as f:
            self.assertEqual(f.read(), file_content)

        # 4. Decrypt temporary file for viewing
        temp_file_path = self.encryptor.decrypt_temp_file(self.temp_dir, key, file_id, "test_doc.txt")
        self.assertTrue(os.path.exists(temp_file_path))
        with open(temp_file_path, "rb") as f:
            self.assertEqual(f.read(), file_content)

        # Cleanup temp viewing files
        self.encryptor.cleanup_temp_files()
        self.assertFalse(os.path.exists(temp_file_path))

        # 5. Delete file from vault
        success_delete = self.encryptor.delete_file_from_vault(self.temp_dir, key, vault_rel_path)
        self.assertTrue(success_delete)
        self.assertFalse(os.path.exists(enc_file_path))
        
        updated_index = self.encryptor.load_index(self.temp_dir, key)
        self.assertNotIn(vault_rel_path, updated_index["files"])

    def test_streaming_encrypt_decrypt_and_tamper(self):
        """Tests chunked streaming file encryption/decryption and tamper detection."""
        key = self.encryptor.derive_key(self.pin, self.salt)
        src_path = os.path.join(self.temp_dir, "large_sample.bin")
        enc_path = os.path.join(self.temp_dir, "large_sample.enc")
        dec_path = os.path.join(self.temp_dir, "large_sample.dec")

        # 2.5 chunks with 1024-byte chunk size
        payload = os.urandom(2500)
        with open(src_path, "wb") as f:
            f.write(payload)

        written_size = self.encryptor.encrypt_file(src_path, enc_path, key, chunk_size=1024)
        self.assertEqual(written_size, len(payload))

        self.encryptor.decrypt_file(enc_path, dec_path, key)
        with open(dec_path, "rb") as f:
            self.assertEqual(f.read(), payload)

        # Tampering with encrypted file must fail authentication
        with open(enc_path, "r+b") as f:
            f.seek(-10, os.SEEK_END)
            b = f.read(1)
            f.seek(-10, os.SEEK_END)
            f.write(bytes([b[0] ^ 0xFF]))
        with self.assertRaises(Exception):
            self.encryptor.decrypt_file(enc_path, dec_path, key)

    def test_path_traversal_blocked(self):
        """Verifies that path traversal in vault paths and file IDs is rejected."""
        key = self.encryptor.initialize_vault(self.temp_dir, self.pin, "TraversalTest")

        # _safe_join rejects '..' and absolute paths
        with self.assertRaises(ValueError):
            self.encryptor._safe_join(self.temp_dir, "../outside.txt")
        with self.assertRaises(ValueError):
            self.encryptor._safe_join(self.temp_dir, "/etc/passwd")

        # add_file_to_vault rejects traversal destination
        src_file = os.path.join(self.temp_dir, "ok.txt")
        with open(src_file, "wb") as f:
            f.write(b"hello")
        self.assertFalse(self.encryptor.add_file_to_vault(self.temp_dir, key, src_file, "../../evil.txt"))

        # extract_file_from_vault rejects traversal file_id
        self.assertFalse(self.encryptor.extract_file_from_vault(self.temp_dir, key, "../../etc/passwd", os.path.join(self.temp_dir, "out.txt")))

        # unprotect_drive rejects crafted index with '..' rel_path
        crafted_index = {"files": {"../escaped.txt": {"id": "nonexistent", "size": 5}}}
        self.encryptor.save_index(self.temp_dir, key, crafted_index)
        ok, msg = self.encryptor.unprotect_drive(self.temp_dir, self.pin)
        self.assertFalse(ok)
        self.assertIn("Path traversal", msg)

    def test_biometric_model_authenticated(self):
        """Verifies biometric.dat is encrypted/authenticated and rejects untrusted replacement."""
        key = self.encryptor.initialize_vault(self.temp_dir, self.pin, "BioAuthTest")
        src_model = os.path.join(self.temp_dir, "src_model.xml")
        dst_model = os.path.join(self.temp_dir, "dst_model.xml")
        model_bytes = b"<opencv_storage><fake_lbph>123</fake_lbph></opencv_storage>"
        with open(src_model, "wb") as f:
            f.write(model_bytes)

        self.encryptor.save_biometric_model(self.temp_dir, key, src_model)
        self.assertTrue(self.encryptor.load_biometric_model(self.temp_dir, key, dst_model))
        with open(dst_model, "rb") as f:
            self.assertEqual(f.read(), model_bytes)

        # Attacker replaces .secure_vault/biometric.dat with an unauthenticated XML model
        bio_vault_path = os.path.join(self.temp_dir, ".secure_vault", "biometric.dat")
        with open(bio_vault_path, "wb") as f:
            f.write(b"<opencv_storage><attacker_model/></opencv_storage>")
        with self.assertRaises(Exception):
            self.encryptor.load_biometric_model(self.temp_dir, key, dst_model)


@unittest.skipUnless(HAS_CV2, "OpenCV (cv2) is not installed in this environment")
class TestFaceAuthCore(unittest.TestCase):
    def setUp(self):
        self.model_dir = tempfile.mkdtemp()
        self.face_auth = USBFaceAuth(self.model_dir)

    def tearDown(self):
        self.face_auth.clear_model()
        if os.path.exists(self.model_dir):
            shutil.rmtree(self.model_dir)

    def test_face_detector_and_recognizer_flow(self):
        """Creates synthetic face arrays and tests the training/verification API."""
        # Create 15 horizontal gradient grayscale images (200x200) for training
        samples = []
        for i in range(15):
            base_gradient = np.tile(np.arange(200, dtype=np.uint8), (200, 1))
            img = np.clip(base_gradient.astype(int) + i, 0, 255).astype(np.uint8)
            samples.append(img)

        # Train model
        train_success = self.face_auth.train_model(samples)
        self.assertTrue(train_success)
        self.assertTrue(self.face_auth.is_trained)
        self.assertTrue(os.path.exists(self.face_auth.model_path))
        
        # Test verification with a matching sample (similar horizontal gradient)
        test_img = np.clip(np.tile(np.arange(200, dtype=np.uint8), (200, 1)).astype(int) + 7, 0, 255).astype(np.uint8)
        
        is_match, score = self.face_auth.verify_face(test_img)
        self.assertTrue(is_match)
        self.assertLess(score, 65.0)

        # Test verification with a mismatching sample (vertical gradient)
        mismatch_img = np.tile(np.arange(200, dtype=np.uint8).reshape(200, 1), (1, 200))
        is_match_fail, fail_score = self.face_auth.verify_face(mismatch_img)
        self.assertFalse(is_match_fail)
        self.assertGreater(fail_score, 65.0)

if __name__ == "__main__":
    unittest.main()
