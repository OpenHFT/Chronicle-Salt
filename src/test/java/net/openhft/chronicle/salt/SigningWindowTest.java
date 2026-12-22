/*
 * Copyright 2013-2026 chronicle.software; SPDX-License-Identifier: Apache-2.0
 */
package net.openhft.chronicle.salt;

import net.openhft.chronicle.bytes.Bytes;
import net.openhft.chronicle.bytes.BytesStore;
import org.junit.Test;

import java.nio.ByteBuffer;
import java.util.Arrays;

import static org.junit.Assert.*;

public class SigningWindowTest {
    @Test
    public void validatesTheReservedPrefixBeforeRequestingAnAddress() {
        Bytes<?> destination = Bytes.allocateElasticDirect(128);
        Bytes<?> key = Bytes.allocateDirect(Ed25519.SECRET_KEY_LENGTH);
        try {
            key.writeSkip(Ed25519.SECRET_KEY_LENGTH);
            destination.writeSkip(128);
            for (int remaining : new int[]{0, Ed25519.SIGNATURE_LENGTH - 1}) {
                destination.readPositionRemaining(1, remaining);
                expectRejection("sigAndMsg must reserve space for the signature",
                        () -> Ed25519.signingMessageLength(destination, key));
                assertEquals(1, destination.readPosition());
            }
            destination.readPositionRemaining(1, Ed25519.SIGNATURE_LENGTH);
            assertEquals(0, Ed25519.signingMessageLength(destination, key));
        } finally {
            key.releaseLast();
            destination.releaseLast();
        }
    }

    @Test
    public void validatesStorageBeforeSelectingNativeAddresses() {
        Bytes<?> heap = Bytes.wrapForRead(new byte[Ed25519.SECRET_KEY_LENGTH]);
        Bytes<?> direct = Bytes.allocateDirect(Ed25519.SECRET_KEY_LENGTH);
        Bytes<?> readOnly = Bytes.wrapForRead(ByteBuffer.allocateDirect(Ed25519.SIGNATURE_LENGTH).asReadOnlyBuffer());
        try {
            direct.writeSkip(Ed25519.SECRET_KEY_LENGTH);
            String error = "signature prefix must be writable direct memory";
            expectRejection(error, () -> Ed25519.signingMessageLength(heap, direct));
            expectRejection(error, () -> Ed25519.signingMessageLength(direct, heap));
            expectRejection(error, () -> Ed25519.signingMessageLength(readOnly, direct));
            assertEquals(0, Ed25519.signingMessageLength(direct, direct));
        } finally {
            readOnly.releaseLast();
            direct.releaseLast();
            heap.releaseLast();
        }
    }

    @Test
    public void partialOverlapAndAdjacentRangesAreDistinguished() {
        // Logical addresses exercise interval arithmetic alone.
        long start = 1024;
        long width = Ed25519.SIGNATURE_LENGTH;
        String error = "signature prefix overlaps the secret key";
        expectRejection(error, () -> Ed25519.requireDisjointSignaturePrefix(start, start + width - 1));
        expectRejection(error, () -> Ed25519.requireDisjointSignaturePrefix(start, start - width + 1));
        Ed25519.requireDisjointSignaturePrefix(start, start + width);
        Ed25519.requireDisjointSignaturePrefix(start, start - width);
    }

    private static void expectRejection(String message, Runnable operation) {
        try {
            operation.run();
            fail("expected input validation");
        } catch (IllegalArgumentException expected) {
            assertEquals(message, expected.getMessage());
        }
    }

    @Test
    public void signsOnlyTheReservedPrefixAtTheReadPosition() {
        Ed25519.KeyPair keys = new Ed25519.KeyPair(7L);
        Bytes<?> signed = Bytes.allocateDirect(160);
        try {
            for (int size : new int[]{0, 16}) {
                signed.clear();
                signed.writeByte((byte) 37);
                signed.writeSkip(Ed25519.SIGNATURE_LENGTH);
                for (int i = 0; i < size; i++)
                    signed.writeByte((byte) i);
                long end = signed.writePosition();
                signed.readPosition(1);
                byte[] message = Arrays.copyOfRange(signed.toByteArray(), Ed25519.SIGNATURE_LENGTH,
                        Ed25519.SIGNATURE_LENGTH + size);
                Ed25519.sign(signed, keys.secretKey);
                assertEquals(1, signed.readPosition());
                assertEquals(end, signed.writePosition());
                assertEquals(37, signed.readByte(0));
                assertTrue(Ed25519.verify(signed, keys.publicKey));
                signed.readSkip(Ed25519.SIGNATURE_LENGTH);
                assertArrayEquals(message, signed.toByteArray());
            }
        } finally {
            signed.releaseLast();
            keys.secretKey.releaseLast();
            keys.publicKey.releaseLast();
        }
    }

    @Test
    public void rejectsASecretKeyUsedAsItsOwnSignatureDestination() {
        Ed25519.KeyPair keys = new Ed25519.KeyPair(7L);
        try {
            byte[] original = keys.secretKey.toByteArray();
            try {
                Ed25519.sign(keys.secretKey, keys.secretKey);
                fail("expected the overlapping prefix to be rejected");
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("overlaps"));
            }
            assertArrayEquals(original, keys.secretKey.toByteArray());
        } finally {
            keys.secretKey.releaseLast();
            keys.publicKey.releaseLast();
        }
    }

    @Test
    public void validatesAuthenticationOverheadBeforeSizingFixedOutput() {
        // A fixed Java-backed output cannot be resized. It also makes this control safe on the parent.
        BytesStore<?, ?> result = BytesStore.wrap(new byte[]{73});
        BytesStore<?, ?> empty = BytesStore.wrap(new byte[0]);
        BytesStore<?, ?> key = BytesStore.wrap(new byte[64]);
        try {
            assertShortInput(() -> EasyBox.decrypt(result, empty, key, key, key));
            assertShortInput(() -> EasyBox.decryptShared(result, empty, key, key));
            assertShortInput(() -> SealedBox.decrypt(result, empty, key, key));
            assertShortInput(() -> Signature.verify(result, empty, key));
            assertEquals(73, result.readByte(0));
        } finally {
            result.releaseLast();
            empty.releaseLast();
            key.releaseLast();
        }
    }

    private static void assertShortInput(Runnable operation) {
        try {
            operation.run();
            fail("expected a truncated input to be rejected");
        } catch (IllegalArgumentException expected) {
            assertEquals("input is shorter than the authentication overhead", expected.getMessage());
        }
    }
}
