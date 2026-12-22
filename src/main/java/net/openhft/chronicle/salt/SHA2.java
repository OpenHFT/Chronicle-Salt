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
import net.openhft.chronicle.core.Maths;

import static net.openhft.chronicle.salt.Sodium.*;

public enum SHA2 {
    ; // none
    static final int HASH_SHA256_BYTES = 32;
    static final int HASH_SHA512_BYTES = 64;

    /**
     * Generate sha256 hash for a given message
     *
     * @param message
     *            - the message to hash
     * @return - the sha256 hash
     */
    public static BytesStore sha256(BytesStore message) {
        return sha256(null, message);
    }

    /**
     * Generate hash for a given message
     *
     * @param result
     *            - the BytesStore to hold the result
     * @param message
     *            - the message to hash
     * @return - the sha256 hash
     */
    public static BytesStore sha256(BytesStore result, BytesStore message) {
        if (message == null)
            throw new IllegalArgumentException("message must not be null");
        int len = Maths.toUInt31(message.readRemaining());
        long msgAddr = Sodium.Util.requireReadableDirect(message, message.readPosition(), len, "message");
        result = Sodium.Util.setSize(result, HASH_SHA256_BYTES);
        long resAddr = Sodium.Util.requireContiguousWritable(result, 0, HASH_SHA256_BYTES, "result");
        checkValid(Sodium.SODIUM.crypto_hash_sha256(resAddr, msgAddr, len), "couldn't SHA256");
        return result;
    }

    /**
     * Append the sha256 hash of a message to a given Bytes handle
     *
     * @param hash256
     *            - the Bytes handle onto which the sha256 hash is appended
     * @param message
     *            - the message to hash
     */
    public static void appendSha256(Bytes<?> hash256, BytesStore<?, ?> message) {
        if (message == null)
            throw new IllegalArgumentException("message must not be null");
        int len = Maths.toUInt31(message.readRemaining());
        long msgAddr = Sodium.Util.requireReadableDirect(message, message.readPosition(), len, "message");
        Sodium.Util.requireWritableDirectTarget(hash256, "hash256");
        long wp = hash256.writePosition();
        hash256.ensureCapacity(wp + HASH_SHA256_BYTES);
        long dstAddr = Sodium.Util.requireContiguousWritable(hash256, wp, HASH_SHA256_BYTES, "hash256");
        checkValid(Sodium.SODIUM.crypto_hash_sha256(dstAddr, msgAddr, len), "couldn't SHA256");
        hash256.writeSkip(HASH_SHA256_BYTES);
    }

    /**
     * Generate sha512 hash for a given message
     *
     * @param message
     *            - the message to hash
     * @return - the sha512 hash
     */
    public static BytesStore sha512(BytesStore message) {
        return sha512(null, message);
    }

    /**
     * Generate sha512 hash for a given message
     *
     * @param result
     *            - the BytesStore to hold the result
     * @param message
     *            - the message to hash
     * @return - the sha512 hash
     */
    public static BytesStore sha512(BytesStore result, BytesStore message) {
        if (message == null)
            throw new IllegalArgumentException("message must not be null");
        int len = Maths.toUInt31(message.readRemaining());
        long msgAddr = Sodium.Util.requireReadableDirect(message, message.readPosition(), len, "message");
        result = Sodium.Util.setSize(result, HASH_SHA512_BYTES);
        long resAddr = Sodium.Util.requireContiguousWritable(result, 0, HASH_SHA512_BYTES, "result");
        checkValid(Sodium.SODIUM.crypto_hash_sha512(resAddr, msgAddr, len), "Couldn't SHA512");
        return result;
    }

    /**
     * Append the sha512 hash of a message to a given Bytes handle
     *
     * @param hash512
     *            - the Bytes handle onto which the sha512 hash is appended
     * @param message
     *            - the message to hash
     */
    public static void appendSha512(Bytes<?> hash512, BytesStore<?, ?> message) {
        if (message == null)
            throw new IllegalArgumentException("message must not be null");
        int len = Maths.toUInt31(message.readRemaining());
        long msgAddr = Sodium.Util.requireReadableDirect(message, message.readPosition(), len, "message");
        Sodium.Util.requireWritableDirectTarget(hash512, "hash512");
        long wp = hash512.writePosition();
        hash512.ensureCapacity(wp + HASH_SHA512_BYTES);
        long dstAddr = Sodium.Util.requireContiguousWritable(hash512, wp, HASH_SHA512_BYTES, "hash512");
        checkValid(Sodium.SODIUM.crypto_hash_sha512(dstAddr, msgAddr, len), "Couldn't SHA512");
        hash512.writeSkip(HASH_SHA512_BYTES);
    }

    /**
     * Wrapper for SHA-256 signing multi-part messages composed of a sequence of arbitrarily-sized chunks
     */
    public static class MultiPartSHA256 {
        public final BytesStore state;

        /**
         * Initialise a wrapper for a single multi-part message exchange
         */
        public MultiPartSHA256() {
            this.state = Bytes.allocateDirect(SIZEOF_CRYPTO_HASH_SHA256_STATE);
            ((Bytes) state).readLimit(SIZEOF_CRYPTO_HASH_SHA256_STATE);

            Sodium.SODIUM.crypto_hash_sha256_init(state.addressForRead(0));
        }

        public void reset() {
            Sodium.SODIUM.crypto_hash_sha256_init(Sodium.Util.requireContiguousWritable(state, 0, SIZEOF_CRYPTO_HASH_SHA256_STATE, "state"));
        }

        /**
         * Add a part to this multi-part hash
         *
         * @param message
         *            - the message to add
         */
        public void add(BytesStore message) {
            if (message == null)
                throw new IllegalArgumentException("message must not be null");
            long len = message.readRemaining();
            long msgAddr = Sodium.Util.requireReadableDirect(message, message.readPosition(), len, "message");
            long stateAddr = Sodium.Util.requireContiguousWritable(state, 0, SIZEOF_CRYPTO_HASH_SHA256_STATE, "state");
            checkValid(Sodium.SODIUM.crypto_hash_sha256_update(stateAddr, msgAddr, len), "Failed to add to multi-part message");
        }

        /**
         * Generate the single hash for the collection of messages
         *
         * @return - the single hash
         */
        public BytesStore hash() {
            return hash(null);
        }

        public BytesStore hash(BytesStore result) {
            long stateAddr = Sodium.Util.requireContiguousWritable(state, 0, SIZEOF_CRYPTO_HASH_SHA256_STATE, "state");
            result = Sodium.Util.setSize(result, HASH_SHA256_BYTES);
            long resAddr = Sodium.Util.requireContiguousWritable(result, 0, HASH_SHA256_BYTES, "result");
            checkValid(Sodium.SODIUM.crypto_hash_sha256_final(stateAddr, resAddr), "Multi-part SHA256 failed");

            return result;
        }
    }

    /**
     * Wrapper for SHA-512 signing multi-part messages composed of a sequence of arbitrarily-sized chunks
     */
    public static class MultiPartSHA512 {
        public final BytesStore state;

        /**
         * Initialise a wrapper for a single multi-part message exchange
         */
        public MultiPartSHA512() {
            this.state = Bytes.allocateDirect(SIZEOF_CRYPTO_HASH_SHA512_STATE);
            ((Bytes) state).readLimit(SIZEOF_CRYPTO_HASH_SHA512_STATE);

            Sodium.SODIUM.crypto_hash_sha512_init(state.addressForRead(0));
        }

        public void reset() {
            Sodium.SODIUM.crypto_hash_sha512_init(Sodium.Util.requireContiguousWritable(state, 0, SIZEOF_CRYPTO_HASH_SHA512_STATE, "state"));
        }

        /**
         * Add a part to this multi-part hash
         *
         * @param message
         *            - the message to add
         */
        public void add(BytesStore message) {
            if (message == null)
                throw new IllegalArgumentException("message must not be null");
            long len = message.readRemaining();
            long msgAddr = Sodium.Util.requireReadableDirect(message, message.readPosition(), len, "message");
            long stateAddr = Sodium.Util.requireContiguousWritable(state, 0, SIZEOF_CRYPTO_HASH_SHA512_STATE, "state");
            checkValid(Sodium.SODIUM.crypto_hash_sha512_update(stateAddr, msgAddr, len), "Failed to add to multi-part message");
        }

        /**
         * Generate the single hash for the collection of messages
         *
         * @return - the single hash
         */
        public BytesStore hash() {
            return hash(null);
        }

        public BytesStore hash(BytesStore result) {
            long stateAddr = Sodium.Util.requireContiguousWritable(state, 0, SIZEOF_CRYPTO_HASH_SHA512_STATE, "state");
            result = Sodium.Util.setSize(result, HASH_SHA512_BYTES);
            long resAddr = Sodium.Util.requireContiguousWritable(result, 0, HASH_SHA512_BYTES, "result");
            checkValid(Sodium.SODIUM.crypto_hash_sha512_final(stateAddr, resAddr), "Multi-part SHA512 failed");

            return result;
        }
    }
}
