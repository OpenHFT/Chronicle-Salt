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
import net.openhft.chronicle.core.OS;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeFalse;

/**
 * Bounds checks of the detached {@link Ed25519#sign(BytesStore, long, long, int, BytesStore)} and
 * {@link Ed25519#verify(BytesStore, long, long, int, BytesStore)} overloads. A negative length or offset must be rejected before it reaches
 * libsodium, where an int -1 becomes a 2^64 - 1 byte message.
 */
@SuppressWarnings("rawtypes")
public class Ed25519DetachedBoundsTest extends BytesForTesting {

    private Ed25519.KeyPair kp;

    @Before
    public void setUp() {
        assumeFalse(OS.isWindows());
        kp = new Ed25519.KeyPair(7L);
    }

    @After
    public void tearDown() {
        if (kp != null) {
            kp.publicKey.releaseLast();
            kp.secretKey.releaseLast();
        }
        cleanup();
    }

    private Bytes<?> signedBuffer() {
        Bytes<?> sm = bytesWithZeros(192);
        for (int i = 64; i < 128; i++)
            sm.writeByte(i, (byte) i);
        sm.writePosition(256);
        Ed25519.sign(sm, 0, 64, 64, kp.secretKey);
        return sm;
    }

    @Test
    public void signRejectsNegativeMessageLength() {
        Bytes<?> sm = bytesWithZeros(192);
        sm.writePosition(256);
        try {
            Ed25519.sign(sm, 0, 64, -1, kp.secretKey);
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    @Test
    public void verifyRejectsNegativeMessageLengthWithValidSignature() {
        Bytes<?> sm = signedBuffer();
        assertTrue(Ed25519.verify(sm, 0, 64, 64, kp.publicKey));
        try {
            Ed25519.verify(sm, 0, 64, -1, kp.publicKey);
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    @Test
    public void verifyRejectsNegativeMessageLengthWithZeroSignature() {
        Bytes<?> sm = bytesWithZeros(192);
        sm.writePosition(256);
        try {
            Ed25519.verify(sm, 0, 64, -1, kp.publicKey);
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    @Test
    public void signRejectsNegativeOffsets() {
        Bytes<?> sm = bytesWithZeros(192);
        sm.writePosition(256);
        try {
            Ed25519.sign(sm, -1, 64, 64, kp.secretKey);
            fail("expected IllegalArgumentException for signatureOffset");
        } catch (IllegalArgumentException expected) {
            // expected
        }
        try {
            Ed25519.sign(sm, 0, -1, 64, kp.secretKey);
            fail("expected IllegalArgumentException for messageOffset");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    @Test
    public void verifyRejectsNegativeOffsets() {
        Bytes<?> sm = signedBuffer();
        try {
            Ed25519.verify(sm, -1, 64, 64, kp.publicKey);
            fail("expected IllegalArgumentException for signatureOffset");
        } catch (IllegalArgumentException expected) {
            // expected
        }
        try {
            Ed25519.verify(sm, 0, -1, 64, kp.publicKey);
            fail("expected IllegalArgumentException for messageOffset");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    @Test
    public void verifyRejectsMessageBeyondReadLimit() {
        Bytes<?> sm = signedBuffer();
        Bytes<?> b = bytesWithZeros(192);
        b.write(0, sm, 0, 128);
        // readLimit 64: only the signature is readable, the message at 64..128 is not
        b.writePosition(64);
        try {
            Ed25519.verify(b, 0, 64, 64, kp.publicKey);
            fail("expected IllegalArgumentException, the message lies past readLimit");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    @Test
    public void verifyAcceptsMessageEndingAtReadLimit() {
        Bytes<?> sm = signedBuffer();
        Bytes<?> b = bytesWithZeros(192);
        b.write(0, sm, 0, 128);
        b.writePosition(128);
        assertTrue(Ed25519.verify(b, 0, 64, 64, kp.publicKey));
        b.writeByte(100, (byte) 0);
        assertFalse(Ed25519.verify(b, 0, 64, 64, kp.publicKey));
    }

    @Test
    public void zeroLengthMessageRoundTrip() {
        Bytes<?> sm = bytesWithZeros(0);
        Ed25519.sign(sm, 0, 64, 0, kp.secretKey);
        assertTrue(Ed25519.verify(sm, 0, 64, 0, kp.publicKey));
    }

    @Test
    public void signRejectsOverlappingDetachedSignatureAndMessage() {
        Bytes<?> sm = bytesWithZeros(192);
        for (int i = 0; i < 128; i++)
            sm.writeByte(i, (byte) (i + 1));
        sm.writePosition(128);
        byte[] snapshot = sm.toByteArray();
        for (long msgOff : new long[]{0L, 16L, 63L}) {
            try {
                Ed25519.sign(sm, 0, msgOff, 64, kp.secretKey);
                fail("expected IllegalArgumentException for overlapping msgOff=" + msgOff);
            } catch (IllegalArgumentException expected) {
                assertTrue(expected.getMessage().contains("overlap"));
            }
        }
        org.junit.Assert.assertArrayEquals(snapshot, sm.toByteArray());
    }

    @Test
    public void signRejectsReadOnlyDirectByteBufferAndHeapBuffersWithoutMutatingWritePosition() {
        java.nio.ByteBuffer ro = java.nio.ByteBuffer.allocateDirect(128).asReadOnlyBuffer();
        BytesStore<?, ?> roStore = BytesStore.wrap(ro);
        try {
            Ed25519.sign(roStore, 0, 64, 16, kp.secretKey);
            fail("expected IllegalArgumentException on read-only direct ByteBuffer");
        } catch (IllegalArgumentException expected) {
            // expected
        }
        for (int i = 0; i < 64; i++)
            org.junit.Assert.assertEquals(0, ro.get(i));

        Bytes<?> heap = Bytes.wrapForWrite(new byte[128]);
        heap.writePosition(12);
        try {
            Ed25519.sign(heap, 0, 64, 16, kp.secretKey);
            fail("expected IllegalArgumentException on heap Bytes");
        } catch (IllegalArgumentException expected) {
            org.junit.Assert.assertEquals(12L, heap.writePosition());
        }
    }

    @Test
    public void detachedVerifyUsesAbsoluteOffsetsIndependentOfReadPosition() {
        Bytes<?> sm = signedBuffer();
        sm.readPosition(sm.readLimit() - 8); // readRemaining == 8 (< 64)
        assertTrue(Ed25519.verify(sm, 0, 64, 64, kp.publicKey));
    }

    @Test
    public void unallocatedElasticDirectBytesGrowCleanlyForDetachedAndAttachedSign() {
        Bytes<?> detached = Bytes.allocateElasticDirect();
        Bytes<?> attached = Bytes.allocateElasticDirect();
        Bytes<?> msg = Bytes.allocateDirect(8);
        try {
            msg.writeLong(0x0102030405060708L);
            Ed25519.sign(detached, 0, 64, 0, kp.secretKey);
            assertTrue(Ed25519.verify(detached, 0, 64, 0, kp.publicKey));
            Ed25519.sign(attached, msg, kp.secretKey);
            assertTrue(Ed25519.verify(attached, kp.publicKey));
        } finally {
            msg.releaseLast();
            attached.releaseLast();
            detached.releaseLast();
        }
    }

    @Test
    public void mappedBytesSingleChunkPositiveAndBoundaryStraddleRejections() throws Exception {
        long page = OS.pageSize();
        java.io.File file = java.io.File.createTempFile("salt-ed25519-mapped-", ".bin");
        file.deleteOnExit();
        net.openhft.chronicle.bytes.MappedBytes mb = net.openhft.chronicle.bytes.MappedBytes.mappedBytes(file, page, 0);
        Bytes<?> msg = Bytes.allocateDirect(16);
        Bytes<?> out = Bytes.allocateDirect(128);
        try {
            // Positive control 1: detached sign & verify wholly within chunk 0
            mb.zeroOut(0, page * 3);
            mb.write(16, new byte[]{1, 2, 3, 4, 5, 6, 7, 8});
            mb.writePosition(page * 3);
            Ed25519.sign(mb, 0, 64, 16, kp.secretKey);
            assertTrue(Ed25519.verify(mb, 0, 64, 16, kp.publicKey));

            // Positive control 2: detached sign & verify wholly within chunk 1 (after chunk switch)
            long chunk1 = page + 16;
            Ed25519.sign(mb, chunk1, chunk1 + 64, 16, kp.secretKey);
            assertTrue(Ed25519.verify(mb, chunk1, chunk1 + 64, 16, kp.publicKey));

            // Straddle chunk 0/1 boundary: [page - 16, page + 48) with overlapSize=0
            long straddle = page - 16;
            mb.addressForRead(straddle);
            assertFalse("test window must straddle mapped chunk safeLimit", mb.bytesStore().inside(straddle, 64));

            // sign2 straddle
            mb.readPositionRemaining(straddle, 80);
            expectIae("sign2 straddle", () -> Ed25519.sign(mb, kp.secretKey));

            // verify2 straddle
            mb.readPositionRemaining(straddle, 80);
            expectIae("verify2 straddle", () -> Ed25519.verify(mb, kp.publicKey));

            // sign3 output straddle
            mb.writePosition(straddle);
            msg.readPositionRemaining(0, 16);
            expectIae("sign3 output straddle", () -> Ed25519.sign(mb, msg, kp.secretKey));

            // sign3 message straddle
            mb.readPositionRemaining(straddle, 32);
            out.clear();
            expectIae("sign3 message straddle", () -> Ed25519.sign(out, mb, kp.secretKey));

            // sign5 signature straddle
            mb.readPositionRemaining(0, page * 3);
            expectIae("sign5 signature straddle", () -> Ed25519.sign(mb, straddle, 64, 16, kp.secretKey));

            // sign5 message straddle
            expectIae("sign5 message straddle", () -> Ed25519.sign(mb, 0, straddle, 64, kp.secretKey));

            // sign5 cross-chunk (signature in chunk 0, message in chunk 2) must not unmap chunk 0
            expectIae("sign5 cross-chunk", () -> Ed25519.sign(mb, 0, page * 2, 16, kp.secretKey));

            // verify5 signature straddle
            expectIae("verify5 signature straddle", () -> Ed25519.verify(mb, straddle, 64, 16, kp.publicKey));

            // verify5 message straddle
            expectIae("verify5 message straddle", () -> Ed25519.verify(mb, 0, straddle, 64, kp.publicKey));

            // verify5 cross-chunk
            expectIae("verify5 cross-chunk", () -> Ed25519.verify(mb, 0, page * 2, 16, kp.publicKey));
        } finally {
            out.releaseLast();
            msg.releaseLast();
            mb.releaseLast();
            file.delete();
        }
    }

    private static void expectIae(String label, Runnable r) {
        try {
            r.run();
            fail("Expected IllegalArgumentException for " + label);
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }
}
