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

import jnr.ffi.byref.LongLongByReference;
import net.openhft.chronicle.bytes.Bytes;
import net.openhft.chronicle.bytes.BytesStore;

import static net.openhft.chronicle.salt.Sodium.SODIUM;
import static net.openhft.chronicle.salt.Sodium.checkValid;

public enum Ed25519 {
    ; // none

    public static final int PRIVATE_KEY_LENGTH = 32;
    public static final int PUBLIC_KEY_LENGTH = 32;
    public static final int SECRET_KEY_LENGTH = PRIVATE_KEY_LENGTH + PUBLIC_KEY_LENGTH;
    public static final int SIGNATURE_LENGTH = 64;
    private static final ThreadLocal<LocalEd25519> CACHED_CRYPTO = ThreadLocal.withInitial(LocalEd25519::new);

    public static Bytes<Void> allocatePublicKey() {
        return Bytes.allocateDirect(PUBLIC_KEY_LENGTH);
    }

    public static Bytes<Void> allocatePrivateKey() {
        return Bytes.allocateDirect(PRIVATE_KEY_LENGTH);
    }

    public static Bytes<Void> allocateSecretKey() {
        return Bytes.allocateDirect(SECRET_KEY_LENGTH);
    }

    public static Bytes<Void> generateRandomBytes(int length) {
        if (length < 0)
            throw new IllegalArgumentException("length " + length + " must not be negative");
        Bytes<Void> bytes = Bytes.allocateElasticDirect(length);
        SODIUM.randombytes(bytes.addressForWrite(0), length);
        bytes.readPositionRemaining(0, length);
        return bytes;
    }

    public static void privateToPublicAndSecret(Bytes<?> publicKey, Bytes<?> secretKey, BytesStore<?, ?> privateKey) {
        if (privateKey == null || privateKey.readRemaining() != PRIVATE_KEY_LENGTH) {
            throw new IllegalArgumentException("privateKey");
        }
        Sodium.Util.requireReadableDirect(privateKey, privateKey.readPosition(), PRIVATE_KEY_LENGTH, "privateKey");
        Sodium.Util.requireWritableDirectTarget(publicKey, "publicKey");
        Sodium.Util.requireWritableDirectTarget(secretKey, "secretKey");

        long pubPos = publicKey.writePosition();
        long secPos = secretKey.writePosition();
        publicKey.ensureCapacity(pubPos + PUBLIC_KEY_LENGTH);
        secretKey.ensureCapacity(secPos + SECRET_KEY_LENGTH);
        long publicKeyAddress = Sodium.Util.requireContiguousWritable(publicKey, pubPos, PUBLIC_KEY_LENGTH, "publicKey");
        long secretKeyAddress = Sodium.Util.requireContiguousWritable(secretKey, secPos, SECRET_KEY_LENGTH, "secretKey");
        long seed = Sodium.Util.requireReadableDirect(privateKey, privateKey.readPosition(), PRIVATE_KEY_LENGTH, "privateKey");
        requireDisjoint(publicKeyAddress, PUBLIC_KEY_LENGTH, secretKeyAddress, SECRET_KEY_LENGTH,
                "publicKey overlaps secretKey");
        requireDisjoint(publicKeyAddress, PUBLIC_KEY_LENGTH, seed, PRIVATE_KEY_LENGTH,
                "publicKey overlaps privateKey");
        requireDisjoint(secretKeyAddress, SECRET_KEY_LENGTH, seed, PRIVATE_KEY_LENGTH,
                "secretKey overlaps privateKey");
        SODIUM.crypto_sign_ed25519_seed_keypair(publicKeyAddress, secretKeyAddress, seed);
        publicKey.readPositionRemaining(pubPos, PUBLIC_KEY_LENGTH);
        secretKey.readPositionRemaining(secPos, SECRET_KEY_LENGTH);
    }

    /**
     * Signs the message following the reserved 64-byte prefix, writing only the prefix.
     * Both inputs must occupy contiguous direct memory. The prefix must be writable
     * and must not overlap the secret key. The buffer positions are preserved.
     */
    public static void sign(BytesStore sigAndMsg, BytesStore<?, ?> secretKey) {
        int messageLength = signingMessageLength(sigAndMsg, secretKey);
        long start = sigAndMsg.readPosition();
        long signatureAddress = Sodium.Util.requireContiguousWritable(sigAndMsg, start, SIGNATURE_LENGTH + (long) messageLength,
                "signature and message");
        long keyPosition = secretKey.readPosition();
        long keyAddress = Sodium.Util.requireReadableDirect(secretKey, keyPosition, SECRET_KEY_LENGTH, "secret key");
        requireDisjointSignaturePrefix(signatureAddress, keyAddress);
        checkValid(SODIUM.crypto_sign_ed25519_detached(signatureAddress, 0, signatureAddress + SIGNATURE_LENGTH,
                messageLength, keyAddress), "Unable to sign");
    }

    static int signingMessageLength(BytesStore<?, ?> sigAndMsg, BytesStore<?, ?> secretKey) {
        if (secretKey == null || secretKey.readRemaining() != SECRET_KEY_LENGTH)
            throw new IllegalArgumentException("Must be a secretKey");
        if (sigAndMsg == null)
            throw new IllegalArgumentException("sigAndMsg must reserve space for the signature");
        long remaining = sigAndMsg.readRemaining();
        if (remaining < SIGNATURE_LENGTH)
            throw new IllegalArgumentException("sigAndMsg must reserve space for the signature");
        long start = sigAndMsg.readPosition();
        if (sigAndMsg.refCount() <= 0 || secretKey.refCount() <= 0
                || !sigAndMsg.isDirectMemory() || !secretKey.isDirectMemory() || !sigAndMsg.readWrite()
                || Sodium.Util.isReadOnlyByteBuffer(sigAndMsg)
                || sigAndMsg.writeLimit() - start < SIGNATURE_LENGTH)
            throw new IllegalArgumentException("signature prefix must be writable direct memory");
        return Math.toIntExact(remaining - SIGNATURE_LENGTH);
    }

    static void requireDisjointSignaturePrefix(long signatureAddress, long keyAddress) {
        if (keyAddress < signatureAddress + SIGNATURE_LENGTH && signatureAddress < keyAddress + SECRET_KEY_LENGTH)
            throw new IllegalArgumentException("signature prefix overlaps the secret key");
    }

    static void requireDisjoint(long addrA, long lenA, long addrB, long lenB, String message) {
        if (lenA > 0 && lenB > 0 && addrB < addrA + lenA && addrA < addrB + lenB)
            throw new IllegalArgumentException(message);
    }

    public static void sign(Bytes<?> signature, BytesStore<?, ?> message, BytesStore<?, ?> secretKey) {
        if (secretKey == null || secretKey.readRemaining() != SECRET_KEY_LENGTH) {
            throw new IllegalArgumentException("Must be a secretKey");
        }
        if (message == null) {
            throw new IllegalArgumentException("message must not be null");
        }
        int msgLen = Math.toIntExact(message.readRemaining());
        long secretKeyAddress = Sodium.Util.requireReadableDirect(secretKey, secretKey.readPosition(), SECRET_KEY_LENGTH, "secretKey");
        Sodium.Util.requireReadableDirect(message, message.readPosition(), msgLen, "message");
        Sodium.Util.requireWritableDirectTarget(signature, "signature");

        long sigPos = signature.writePosition();
        long outLen = SIGNATURE_LENGTH + (long) msgLen;
        signature.ensureCapacity(sigPos + outLen);
        long sigAddr = Sodium.Util.requireContiguousWritable(signature, sigPos, outLen, "signature");
        requireDisjoint(sigAddr, outLen, secretKeyAddress, SECRET_KEY_LENGTH,
                "signature output overlaps the secret key");
        CACHED_CRYPTO.get().sign(signature, message, secretKey);
    }

    /**
     * Signs {@code messageLength} bytes at {@code messageOffset} and writes the detached signature at {@code signatureOffset}. Offsets are
     * absolute positions in {@code sigAndMsg}. If {@code sigAndMsg} is a {@link Bytes} it is grown as needed, otherwise both regions must
     * lie within its {@code writeLimit()}, occupy contiguous direct writable memory, and not overlap each other or {@code secretKey}.
     *
     * @throws IllegalArgumentException
     *             if an offset or {@code messageLength} is negative, a region does not fit or is non-direct/read-only, or signature and message overlap
     */
    public static void sign(BytesStore<?, ?> sigAndMsg, long signatureOffset, long messageOffset, int messageLength, BytesStore<?, ?> secretKey) {
        checkDetached(signatureOffset, messageOffset, messageLength);
        if (messageLength > 0
                && messageOffset < signatureOffset + SIGNATURE_LENGTH
                && signatureOffset < messageOffset + (long) messageLength) {
            throw new IllegalArgumentException("detached signature and message regions must not overlap");
        }
        if (secretKey == null || secretKey.readRemaining() != SECRET_KEY_LENGTH) {
            throw new IllegalArgumentException("Must be a secretKey");
        }
        Sodium.Util.requireReadableDirect(secretKey, secretKey.readPosition(), SECRET_KEY_LENGTH, "secretKey");
        Sodium.Util.requireWritableDirectTarget(sigAndMsg, "sigAndMsg");

        long maxLength = Math.max(signatureOffset + Ed25519.SIGNATURE_LENGTH, messageOffset + (long) messageLength);
        if (sigAndMsg instanceof Bytes) {
            final Bytes<?> bytes = (Bytes) sigAndMsg;
            bytes.ensureCapacity(maxLength);
            if (sigAndMsg.readLimit() < maxLength)
                bytes.writePosition(maxLength);
        } else if (sigAndMsg.writeLimit() < maxLength) {
            throw new IllegalArgumentException("signature and message end at " + maxLength + " but writeLimit is " + sigAndMsg.writeLimit());
        }
        Sodium.Util.requireContiguousWritable(sigAndMsg, signatureOffset, SIGNATURE_LENGTH, "signature");
        if (messageLength > 0 && !sigAndMsg.bytesStore().inside(messageOffset, messageLength)) {
            if (sigAndMsg instanceof net.openhft.chronicle.bytes.MappedBytes)
                throw new IllegalArgumentException("detached signature and message must reside in the same mapped chunk");
            throw new IllegalArgumentException("message must occupy one contiguous buffer");
        }
        CACHED_CRYPTO.get().sign_detached(sigAndMsg, signatureOffset, messageOffset, messageLength, secretKey);
    }

    public static boolean verify(BytesStore<?, ?> sigAndMsg, BytesStore<?, ?> publicKey) {
        if (sigAndMsg == null || sigAndMsg.readRemaining() < SIGNATURE_LENGTH) {
            throw new IllegalArgumentException("sigAndMsg");
        }
        if (publicKey == null || publicKey.readRemaining() != PUBLIC_KEY_LENGTH) {
            throw new IllegalArgumentException("publicKey");
        }
        int totalLen = Math.toIntExact(sigAndMsg.readRemaining());
        Sodium.Util.requireReadableDirect(sigAndMsg, sigAndMsg.readPosition(), totalLen, "sigAndMsg");
        Sodium.Util.requireReadableDirect(publicKey, publicKey.readPosition(), PUBLIC_KEY_LENGTH, "publicKey");
        return CACHED_CRYPTO.get().verify(sigAndMsg, publicKey);
    }

    /**
     * Verifies the detached signature at {@code signatureOffset} over {@code messageLength} bytes at {@code messageOffset}. Offsets are
     * absolute positions in {@code sigAndMsg}, and both regions must lie within its {@code readLimit()} independent of {@code readPosition()}.
     *
     * @throws IllegalArgumentException
     *             if an offset or {@code messageLength} is negative, a region ends past {@code readLimit()}, or inputs are not contiguous direct memory
     */
    public static boolean verify(BytesStore<?, ?> sigAndMsg, long signatureOffset, long messageOffset, int messageLength,
            BytesStore<?, ?> publicKey) {
        checkDetached(signatureOffset, messageOffset, messageLength);
        if (sigAndMsg == null)
            throw new IllegalArgumentException("sigAndMsg");
        long maxLength = Math.max(signatureOffset + Ed25519.SIGNATURE_LENGTH, messageOffset + (long) messageLength);
        if (sigAndMsg.readLimit() < maxLength)
            throw new IllegalArgumentException("signature and message end at " + maxLength + " but readLimit is " + sigAndMsg.readLimit());
        if (publicKey == null || publicKey.readRemaining() != PUBLIC_KEY_LENGTH) {
            throw new IllegalArgumentException("publicKey");
        }
        Sodium.Util.requireReadableDirect(sigAndMsg, signatureOffset, SIGNATURE_LENGTH, "signature");
        if (messageLength > 0 && sigAndMsg instanceof net.openhft.chronicle.bytes.MappedBytes
                && !sigAndMsg.bytesStore().inside(messageOffset, messageLength)) {
            throw new IllegalArgumentException("detached signature and message must reside in the same mapped chunk");
        }
        Sodium.Util.requireReadableDirect(sigAndMsg, messageOffset, messageLength, "message");
        Sodium.Util.requireReadableDirect(publicKey, publicKey.readPosition(), PUBLIC_KEY_LENGTH, "publicKey");
        return CACHED_CRYPTO.get().verify_detached(sigAndMsg, signatureOffset, messageOffset, messageLength, publicKey);
    }

    private static void checkDetached(long signatureOffset, long messageOffset, int messageLength) {
        // libsodium takes the length as an unsigned 64-bit value, so -1 would be read as 2^64 - 1 bytes
        if (messageLength < 0)
            throw new IllegalArgumentException("messageLength " + messageLength + " must not be negative");
        if (signatureOffset < 0)
            throw new IllegalArgumentException("signatureOffset " + signatureOffset + " must not be negative");
        if (messageOffset < 0)
            throw new IllegalArgumentException("messageOffset " + messageOffset + " must not be negative");
        if (signatureOffset > Long.MAX_VALUE - SIGNATURE_LENGTH
                || messageOffset > Long.MAX_VALUE - messageLength)
            throw new IllegalArgumentException("detached signature or message end exceeds the offset range");
    }

    public static void generatePrivateKey(Bytes<?> privateKey) {
        Sodium.Util.requireWritableDirectTarget(privateKey, "privateKey");
        privateKey.ensureCapacity(PRIVATE_KEY_LENGTH);
        long address = Sodium.Util.requireContiguousWritable(privateKey, 0, PRIVATE_KEY_LENGTH, "privateKey");
        SODIUM.randombytes(address, PRIVATE_KEY_LENGTH);
        privateKey.readPositionRemaining(0, PRIVATE_KEY_LENGTH);
    }

    public static Bytes<Void> generatePrivateKey() {
        Bytes<Void> privateKey = Bytes.allocateDirect(PRIVATE_KEY_LENGTH);
        generatePrivateKey(privateKey);
        return privateKey;
    }

    public static void generatePublicAndSecretKey(Bytes<Void> publicKey, Bytes<Void> secretKey) {
        Bytes<Void> privateKey = Bytes.allocateDirect(PRIVATE_KEY_LENGTH);

        try {
            generatePrivateKey(privateKey);
            privateToPublicAndSecret(publicKey, secretKey, privateKey);

        } finally {
            privateKey.releaseLast();
        }
    }

    static class LocalEd25519 {

        // Not thread safe or needed.
        @Deprecated final LongLongByReference sigLen = new LongLongByReference(0);
        @Deprecated final Bytes<?> buffer = Bytes.allocateElasticDirect(64); // retained for binary compatibility only

        void sign(Bytes<?> sigAndMsg, BytesStore<?, ?> message, BytesStore<?, ?> secretKey) {
            int msgLen = Math.toIntExact(message.readRemaining());
            long signatureAddress = sigAndMsg.addressForWrite(sigAndMsg.writePosition());
            long messageAddress = msgLen == 0 ? signatureAddress : message.addressForRead(message.readPosition());
            long secretKeyAddress = secretKey.addressForRead(secretKey.readPosition());
            checkValid(SODIUM.crypto_sign_ed25519(signatureAddress, sigLen, messageAddress, msgLen, secretKeyAddress), "Unable to sign");
            long bytesToSkip = sigLen.longValue();
            sigAndMsg.writeSkip(bytesToSkip);
        }

        void sign_detached(BytesStore<?, ?> sigAndMsg, long signatureOffset, long messageOffset, int messageLength, BytesStore<?, ?> secretKey) {
            long signatureAddress = sigAndMsg.addressForWrite(signatureOffset);
            long messageAddress = messageLength == 0 ? signatureAddress : sigAndMsg.addressForRead(messageOffset);
            long secretKeyAddress = secretKey.addressForRead(secretKey.readPosition());
            requireDisjoint(signatureAddress, SIGNATURE_LENGTH, messageAddress, messageLength,
                    "detached signature and message regions must not overlap");
            requireDisjointSignaturePrefix(signatureAddress, secretKeyAddress);
            checkValid(SODIUM.crypto_sign_ed25519_detached(signatureAddress, 0, messageAddress, messageLength, secretKeyAddress), "Unable to sign");
        }

        boolean verify(BytesStore<?, ?> sigAndMsg, BytesStore<?, ?> publicKey) {
            int totalLength = Math.toIntExact(sigAndMsg.readRemaining());
            long sigAndMsgAddress = sigAndMsg.addressForRead(sigAndMsg.readPosition());
            long publicKeyAddress = publicKey.addressForRead(publicKey.readPosition());
            int ret = SODIUM.crypto_sign_ed25519_open(0, 0, sigAndMsgAddress, totalLength, publicKeyAddress);
            return ret == 0;
        }

        boolean verify_detached(BytesStore<?, ?> sigAndMsg, long signatureOffset, long messageOffset, int messageLength, BytesStore<?, ?> publicKey) {
            long signatureAddress = sigAndMsg.addressForRead(signatureOffset);
            long messageAddress = messageLength == 0 ? signatureAddress : sigAndMsg.addressForRead(messageOffset);
            long publicKeyAddress = publicKey.addressForRead(publicKey.readPosition());
            int ret = SODIUM.crypto_sign_ed25519_verify_detached(signatureAddress, messageAddress, messageLength, publicKeyAddress);
            return ret == 0;
        }
    }

    public static class KeyPair {
        public final Bytes<?> publicKey = Bytes.allocateDirect(PUBLIC_KEY_LENGTH);
        public final Bytes<?> secretKey = Bytes.allocateDirect(SECRET_KEY_LENGTH);

        public KeyPair(long id) {
            Bytes<Void> privateKey = Bytes.allocateDirect(PRIVATE_KEY_LENGTH);
            privateKey.zeroOut(0, PRIVATE_KEY_LENGTH);
            privateKey.writeLong(PRIVATE_KEY_LENGTH - Long.BYTES, id);
            privateKey.writeSkip(PRIVATE_KEY_LENGTH);
            privateToPublicAndSecret(publicKey, secretKey, privateKey);
            privateKey.releaseLast();
        }

        public KeyPair(char ch) {
            Bytes<Void> privateKey = Bytes.allocateDirect(PRIVATE_KEY_LENGTH);
            while (privateKey.writeRemaining() > 0)
                privateKey.append(ch);
            privateToPublicAndSecret(publicKey, secretKey, privateKey);
            privateKey.releaseLast();
        }
    }
}
