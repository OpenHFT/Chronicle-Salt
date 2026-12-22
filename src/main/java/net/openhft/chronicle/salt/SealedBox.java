/*
 * Copyright 2016-2022 chronicle.software
 *
 *       https://chronicle.software
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.openhft.chronicle.salt;

import net.openhft.chronicle.bytes.Bytes;
import net.openhft.chronicle.bytes.BytesStore;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

import static net.openhft.chronicle.salt.Sodium.*;

public enum SealedBox {
    ; // none

    /**
     * Anonymously encrypt a message given a receivers public key
     *
     * @param message
     *            - the cleartext message
     * @param publicKey
     *            - the recipients public key
     * @return - the ciphertext BytesStore corresponding to the clearText message
     */
    @NotNull
    public static BytesStore encrypt(@NotNull BytesStore message, @NotNull PublicKey publicKey) {
        return encrypt(null, message, publicKey);
    }

    /**
     * As above, but result BytesStore is passed in first arg
     *
     * @param result
     *            - the ByteStore for the ciphertext result
     * @param message
     *            - the cleartext message
     * @param publicKey
     *            - the recipients public key
     * @return - the ciphertext BytesStore (echoes arg1)
     */
    @NotNull
    public static BytesStore encrypt(@Nullable BytesStore result, @NotNull BytesStore message, @NotNull PublicKey publicKey) {
        return encrypt(result, message, publicKey.store);
    }

    /**
     * Underlying encrypt call taking explicit BytesStores Where possible the strongly-typed versions above should be preferred
     *
     * @param result
     *            - the ByteStore for the ciphertext result
     * @param message
     *            - the cleartext message
     * @param publicKey
     *            - the recipients public key
     * @return - the ciphertext BytesStore (echoes arg1)
     * @throws IllegalArgumentException
     *             if the public key has fewer readable bytes than libsodium requires
     */
    @NotNull
    public static BytesStore encrypt(@Nullable BytesStore result, @NotNull BytesStore message, @NotNull BytesStore publicKey) {
        if (publicKey == null)
            throw new RuntimeException("Encryption failed. Public key not available.");
        if (message == null)
            throw new IllegalArgumentException("message must not be null");
        long pkAddr = Sodium.Util.checkSize(publicKey, CRYPTO_BOX_PUBLICKEYBYTES, "public key");

        int length = Math.toIntExact(message.readRemaining());
        long msgAddr = Sodium.Util.requireReadableDirect(message, message.readPosition(), length, "message");
        long resultLength = (long) length + CRYPTO_BOX_SEALBYTES;
        result = Sodium.Util.setSize(result, resultLength);
        long resAddr = Sodium.Util.requireContiguousWritable(result, 0, resultLength, "result");

        checkValid(SODIUM.crypto_box_seal(resAddr, msgAddr, length, pkAddr), "Encryption failed");
        return result;
    }

    /**
     * Decrypt a message given own (receiver's) public and secret keys
     *
     * @param ciphertext
     *            - the encrypted message
     * @param publicKey
     *            - receiver's public key
     * @param secretKey
     *            - receiver's private key
     * @return - the cleartext BytesStore
     */
    @NotNull
    public static BytesStore decrypt(@NotNull BytesStore ciphertext, @NotNull PublicKey publicKey, @NotNull SecretKey secretKey) {
        return decrypt(null, ciphertext, publicKey, secretKey);
    }

    /**
     * As above, but result BytesStore is passed in first arg
     *
     * @param result
     *            - the BytesStore for the cleartext result
     * @param ciphertext
     *            - the encrypted message
     * @param publicKey
     *            - receiver's public key
     * @param secretKey
     *            - receiver's private key
     * @return - the cleartext BytesStore (echoes arg1)
     */
    @NotNull
    public static BytesStore decrypt(@Nullable BytesStore result, @NotNull BytesStore ciphertext, @NotNull PublicKey publicKey,
            @NotNull SecretKey secretKey) {
        return decrypt(result, ciphertext, publicKey.store, secretKey.store);
    }

    /**
     * Underlying decrypt call taking explicit BytesStores Where possible the strongly-typed versions above should be preferred
     *
     * @param result
     *            - the BytesStore for the cleartext result
     * @param ciphertext
     *            - the encrypted message
     * @param publicKey
     *            - receiver's public key
     * @param secretKey
     *            - receiver's private key
     * @return - the cleartext BytesStore
     * @throws IllegalArgumentException
     *             if a key has fewer readable bytes than libsodium requires
     */
    @NotNull
    public static BytesStore decrypt(@Nullable BytesStore result, @NotNull BytesStore ciphertext, @NotNull BytesStore publicKey,
            @NotNull BytesStore secretKey) {
        if (publicKey == null)
            throw new RuntimeException("Decryption failed. Public key not available.");
        if (secretKey == null)
            throw new RuntimeException("Decryption failed. Private key not available.");
        if (ciphertext == null)
            throw new IllegalArgumentException("ciphertext must not be null");
        int length = Math.toIntExact(ciphertext.readRemaining());
        if (length < CRYPTO_BOX_SEALBYTES)
            throw new IllegalArgumentException("input is shorter than the authentication overhead");
        long pkAddr = Sodium.Util.checkSize(publicKey, CRYPTO_BOX_PUBLICKEYBYTES, "public key");
        long skAddr = Sodium.Util.checkSize(secretKey, CRYPTO_BOX_SECRETKEYBYTES, "secret key");

        long ctAddr = Sodium.Util.requireReadableDirect(ciphertext, ciphertext.readPosition(), length, "ciphertext");
        long resultLength = (long) length - CRYPTO_BOX_SEALBYTES;
        result = Sodium.Util.setSize(result, resultLength);
        long resAddr = Sodium.Util.requireContiguousWritable(result, 0, resultLength, "result");

        checkValid(SODIUM.crypto_box_seal_open(resAddr, ctAddr, length, pkAddr, skAddr),
                "Decryption failed. Ciphertext failed verification");
        return result;
    }

    /**
     * Helper class to manage the public part of a KeyPair A PublicKey is created internally as part of a KeyPair, and provides a
     * strongly-typed wrapper over the underlying BytesStore
     */
    public static class PublicKey {
        public final BytesStore store;

        private PublicKey() {
            this.store = Bytes.allocateDirect(CRYPTO_BOX_PUBLICKEYBYTES);
            ((Bytes) store).readLimit(CRYPTO_BOX_PUBLICKEYBYTES);
        }

        public long address() {
            return store.addressForRead(0);
        }
    }

    /**
     * Helper class to manage the secret part of a KeyPair A SecretKey is created internally as part of a KeyPair, and provides a
     * strongly-typed wrapper over the underlying BytesStore
     */
    public static class SecretKey {
        public final BytesStore store;

        private SecretKey() {
            this.store = Bytes.allocateDirect(CRYPTO_BOX_SECRETKEYBYTES);
            ((Bytes) store).readLimit(CRYPTO_BOX_SECRETKEYBYTES);
        }

        public long address() {
            return store.addressForRead(0);
        }

        /**
         * safely wipe the memory backing this key when finished
         */
        public void wipe() {
            SODIUM.sodium_memzero(address(), CRYPTO_BOX_SECRETKEYBYTES);
        }
    }

    /**
     * Helper class to handle KeyPair creation Explicitly named static methods are provided for consistency with EasyBox where they
     * differentiate normal vs deterministic calls (As noted below, deterministic calls are not meaningful for sealed boxes)
     */
    public static class KeyPair {
        public final PublicKey publicKey;
        public final SecretKey secretKey;

        private KeyPair() {
            this.secretKey = new SecretKey();
            this.publicKey = new PublicKey();

            SODIUM.crypto_box_keypair(publicKey.address(), secretKey.address());
        }

        /**
         * Generate random public/private key pair
         *
         * @return a random public/private key pair
         */
        public static KeyPair generate() {
            return new KeyPair();
        }

        /**
         * NB: For SealedBox, deterministic keys are of no use as the ephemeral key pair which libsodium sealed boxes use under the hood is
         * not exposed and cannot be controlled. As a result, even with a deterministic key pair for the receiver the ciphertext for a given
         * cleartext will change from run to run
         */

        /**
         * safely wipe the memory backing this key when finished
         */
        public void wipe() {
            secretKey.wipe();
        }
    }
}
