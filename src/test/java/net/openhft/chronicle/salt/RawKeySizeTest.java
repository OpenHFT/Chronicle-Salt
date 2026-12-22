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
import org.junit.Before;
import org.junit.Test;

import static net.openhft.chronicle.salt.TestUtil.nativeBytesStore;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.junit.Assume.assumeFalse;

/**
 * The raw BytesStore overloads must reject a key, nonce or signature whose readRemaining() is shorter than the size libsodium reads. Each
 * short store below still holds the real bytes past its readLimit, so without a check libsodium would quietly use them. The checks run
 * before any native call, so these tests do not need the JNI bridge used by EasyBox.encrypt/decrypt.
 */
public class RawKeySizeTest {

    @Before
    public void testOS() {
        assumeFalse(OS.isWindows());
    }

    /**
     * Copy of the given store whose read window is truncated to the given length; the remaining bytes stay in the allocation.
     */
    private static BytesStore truncated(BytesStore original, int length) {
        Bytes<?> copy = Bytes.allocateDirect(original.readRemaining());
        copy.write(original);
        copy.readLimit(length);
        return copy;
    }

    private static void assertRejected(String what, int size, Runnable call) {
        try {
            call.run();
            fail("Expected IllegalArgumentException for a short " + what);
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage();
            assertTrue(msg, msg.contains(what) && msg.contains(String.valueOf(size)));
        }
    }

    @Test
    public void sealedBoxEncryptShortPublicKey() {
        SealedBox.KeyPair kp = SealedBox.KeyPair.generate();
        BytesStore message = nativeBytesStore("mmmmmmmmmm");
        BytesStore pk = truncated(kp.publicKey.store, 4);
        assertRejected("public key", 32, () -> SealedBox.encrypt(null, message, pk));
    }

    @Test
    public void sealedBoxDecryptShortKeys() {
        SealedBox.KeyPair kp = SealedBox.KeyPair.generate();
        BytesStore c = SealedBox.encrypt(nativeBytesStore("mmmmmmmmmm"), kp.publicKey);
        BytesStore pk = truncated(kp.publicKey.store, 4);
        BytesStore sk = truncated(kp.secretKey.store, 4);
        assertRejected("public key", 32, () -> SealedBox.decrypt(null, c, pk, kp.secretKey.store));
        assertRejected("secret key", 32, () -> SealedBox.decrypt(null, c, kp.publicKey.store, sk));
    }

    @Test
    public void signatureSignShortSecretKey() {
        Signature.KeyPair kp = Signature.KeyPair.generate();
        BytesStore message = nativeBytesStore("mmmmmmmmmm");
        BytesStore sk = truncated(kp.secretKey.store, 8);
        assertRejected("secret key", 64, () -> Signature.sign(null, message, sk));
    }

    @Test
    public void signatureVerifyShortPublicKey() {
        Signature.KeyPair kp = Signature.KeyPair.generate();
        BytesStore signed = Signature.sign(nativeBytesStore("mmmmmmmmmm"), kp.secretKey);
        BytesStore pk = truncated(kp.publicKey.store, 3);
        assertRejected("public key", 32, () -> Signature.verify(null, signed, pk));
    }

    @Test
    public void multiPartSignShortSecretKey() {
        Signature.KeyPair kp = Signature.KeyPair.generate();
        Signature.MultiPart multi = new Signature.MultiPart();
        multi.add(nativeBytesStore("mmmmmmmmmm"));
        BytesStore sk = truncated(kp.secretKey.store, 8);
        assertRejected("secret key", 64, () -> multi.sign(sk));
    }

    @Test
    public void multiPartVerifyShortPublicKeyOrSignature() {
        Signature.KeyPair kp = Signature.KeyPair.generate();
        Signature.MultiPart multi = new Signature.MultiPart();
        multi.add(nativeBytesStore("mmmmmmmmmm"));
        BytesStore signature = multi.sign(kp.secretKey);

        Signature.MultiPart recv1 = new Signature.MultiPart();
        recv1.add(nativeBytesStore("mmmmmmmmmm"));
        BytesStore pk = truncated(kp.publicKey.store, 3);
        assertRejected("public key", 32, () -> recv1.verify(signature, pk));

        Signature.MultiPart recv2 = new Signature.MultiPart();
        recv2.add(nativeBytesStore("mmmmmmmmmm"));
        BytesStore sig = truncated(signature, 10);
        assertRejected("signature", 64, () -> recv2.verify(sig, kp.publicKey.store));
    }

    @Test
    public void easyBoxEncryptShortNonceOrKeys() {
        EasyBox.KeyPair alice = EasyBox.KeyPair.generate();
        EasyBox.KeyPair bob = EasyBox.KeyPair.generate();
        EasyBox.Nonce nonce = EasyBox.Nonce.generate();
        BytesStore message = nativeBytesStore("mmmmmmmmmm");
        BytesStore n = truncated(nonce.store, 2);
        BytesStore pk = truncated(bob.publicKey.store, 2);
        BytesStore sk = truncated(alice.secretKey.store, 2);
        assertRejected("nonce", 24, () -> EasyBox.encrypt(null, message, n, bob.publicKey.store, alice.secretKey.store));
        assertRejected("public key", 32, () -> EasyBox.encrypt(null, message, nonce.store, pk, alice.secretKey.store));
        assertRejected("secret key", 32, () -> EasyBox.encrypt(null, message, nonce.store, bob.publicKey.store, sk));
    }

    @Test
    public void easyBoxDecryptShortNonceOrKeys() {
        EasyBox.KeyPair alice = EasyBox.KeyPair.generate();
        EasyBox.KeyPair bob = EasyBox.KeyPair.generate();
        EasyBox.Nonce nonce = EasyBox.Nonce.generate();
        // crypto_box_easy == beforenm + afternm, so this is the ciphertext EasyBox.encrypt would produce without needing the JNI bridge
        BytesStore c = EasyBox.encryptShared(nativeBytesStore("mmmmmmmmmm"), nonce, EasyBox.SharedKey.precalc(bob.publicKey, alice.secretKey));
        BytesStore n = truncated(nonce.store, 2);
        BytesStore pk = truncated(alice.publicKey.store, 2);
        BytesStore sk = truncated(bob.secretKey.store, 2);
        assertRejected("nonce", 24, () -> EasyBox.decrypt(null, c, n, alice.publicKey.store, bob.secretKey.store));
        assertRejected("public key", 32, () -> EasyBox.decrypt(null, c, nonce.store, pk, bob.secretKey.store));
        assertRejected("secret key", 32, () -> EasyBox.decrypt(null, c, nonce.store, alice.publicKey.store, sk));
    }

    @Test
    public void easyBoxEncryptSharedShortNonceOrKey() {
        EasyBox.KeyPair alice = EasyBox.KeyPair.generate();
        EasyBox.KeyPair bob = EasyBox.KeyPair.generate();
        EasyBox.SharedKey shared = EasyBox.SharedKey.precalc(alice, bob);
        EasyBox.Nonce nonce = EasyBox.Nonce.generate();
        BytesStore message = nativeBytesStore("mmmmmmmmmm");
        BytesStore n = truncated(nonce.store, 2);
        BytesStore key = truncated(shared.store, 2);
        assertRejected("nonce", 24, () -> EasyBox.encryptShared(null, message, n, shared.store));
        assertRejected("shared key", 32, () -> EasyBox.encryptShared(null, message, nonce.store, key));
    }

    @Test
    public void easyBoxDecryptSharedShortNonceOrKey() {
        EasyBox.KeyPair alice = EasyBox.KeyPair.generate();
        EasyBox.KeyPair bob = EasyBox.KeyPair.generate();
        EasyBox.SharedKey shared = EasyBox.SharedKey.precalc(alice, bob);
        EasyBox.Nonce nonce = EasyBox.Nonce.generate();
        BytesStore c = EasyBox.encryptShared(nativeBytesStore("mmmmmmmmmm"), nonce, shared);
        BytesStore n = truncated(nonce.store, 2);
        BytesStore key = truncated(shared.store, 2);
        assertRejected("nonce", 24, () -> EasyBox.decryptShared(null, c, n, shared.store));
        assertRejected("shared key", 32, () -> EasyBox.decryptShared(null, c, nonce.store, key));
    }

    private static void assertIae(String label, Runnable call) {
        try {
            call.run();
            fail("Expected IllegalArgumentException for " + label);
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    private static void assertAllZero(java.nio.ByteBuffer bb, String label) {
        for (int i = 0; i < bb.capacity(); i++) {
            if (bb.get(i) != 0)
                fail("Read-only direct ByteBuffer was mutated by " + label + " at index " + i + ": " + bb.get(i));
        }
    }

    @Test
    public void rawOverloadsRejectReadOnlyDirectBuffersAndHeapAndStraddlingMappedBytes() throws Exception {
        BytesStore message = nativeBytesStore("hello-world-msg!");
        Bytes<?> heapMsg = Bytes.from("hello-heap-msg!!");
        Bytes<?> heapOut = Bytes.wrapForWrite(new byte[160]);

        Signature.KeyPair sigKp = Signature.KeyPair.generate();
        BytesStore signed = Signature.sign(message, sigKp.secretKey);
        java.nio.ByteBuffer roSig80 = java.nio.ByteBuffer.allocateDirect(80).asReadOnlyBuffer();
        java.nio.ByteBuffer roSig16 = java.nio.ByteBuffer.allocateDirect(16).asReadOnlyBuffer();
        assertIae("Signature.sign(ro result)", () -> Signature.sign(BytesStore.wrap(roSig80), message, sigKp.secretKey.store));
        assertAllZero(roSig80, "Signature.sign");
        assertIae("Signature.sign(heap msg)", () -> Signature.sign(null, heapMsg, sigKp.secretKey.store));
        assertIae("Signature.sign(heap result)", () -> Signature.sign(heapOut, message, sigKp.secretKey.store));
        assertIae("Signature.verify(ro result)", () -> Signature.verify(BytesStore.wrap(roSig16), signed, sigKp.publicKey.store));
        assertAllZero(roSig16, "Signature.verify");
        assertIae("Signature.verify(heap signed)", () -> Signature.verify(null, Bytes.wrapForRead(signed.toByteArray()), sigKp.publicKey.store));
        Signature.MultiPart mp = new Signature.MultiPart();
        assertIae("Signature.MultiPart.add(heap)", () -> mp.add(heapMsg));

        EasyBox.KeyPair alice = EasyBox.KeyPair.generate();
        EasyBox.KeyPair bob = EasyBox.KeyPair.generate();
        EasyBox.SharedKey shared = EasyBox.SharedKey.precalc(alice, bob);
        EasyBox.Nonce nonce = EasyBox.Nonce.generate();
        BytesStore ct = EasyBox.encryptShared(message, nonce, shared);

        java.nio.ByteBuffer roBox32 = java.nio.ByteBuffer.allocateDirect(32).asReadOnlyBuffer();
        java.nio.ByteBuffer roBox16 = java.nio.ByteBuffer.allocateDirect(16).asReadOnlyBuffer();
        assertIae("EasyBox.encrypt(ro result)", () -> EasyBox.encrypt(BytesStore.wrap(roBox32), message, nonce.store, bob.publicKey.store, alice.secretKey.store));
        assertAllZero(roBox32, "EasyBox.encrypt");
        assertIae("EasyBox.encrypt(heap msg)", () -> EasyBox.encrypt(null, heapMsg, nonce.store, bob.publicKey.store, alice.secretKey.store));
        assertIae("EasyBox.encryptShared(ro result)", () -> EasyBox.encryptShared(BytesStore.wrap(roBox32), message, nonce.store, shared.store));
        assertAllZero(roBox32, "EasyBox.encryptShared");
        assertIae("EasyBox.decrypt(ro result)", () -> EasyBox.decrypt(BytesStore.wrap(roBox16), ct, nonce.store, alice.publicKey.store, bob.secretKey.store));
        assertAllZero(roBox16, "EasyBox.decrypt");
        assertIae("EasyBox.decryptShared(ro result)", () -> EasyBox.decryptShared(BytesStore.wrap(roBox16), ct, nonce.store, shared.store));
        assertAllZero(roBox16, "EasyBox.decryptShared");

        SealedBox.KeyPair sealKp = SealedBox.KeyPair.generate();
        BytesStore sealed = SealedBox.encrypt(message, sealKp.publicKey);
        java.nio.ByteBuffer roSeal64 = java.nio.ByteBuffer.allocateDirect(64).asReadOnlyBuffer();
        java.nio.ByteBuffer roSeal16 = java.nio.ByteBuffer.allocateDirect(16).asReadOnlyBuffer();
        assertIae("SealedBox.encrypt(ro result)", () -> SealedBox.encrypt(BytesStore.wrap(roSeal64), message, sealKp.publicKey.store));
        assertAllZero(roSeal64, "SealedBox.encrypt");
        assertIae("SealedBox.encrypt(heap msg)", () -> SealedBox.encrypt(null, heapMsg, sealKp.publicKey.store));
        assertIae("SealedBox.decrypt(ro result)", () -> SealedBox.decrypt(BytesStore.wrap(roSeal16), sealed, sealKp.publicKey.store, sealKp.secretKey.store));
        assertAllZero(roSeal16, "SealedBox.decrypt");

        java.nio.ByteBuffer roHash32 = java.nio.ByteBuffer.allocateDirect(32).asReadOnlyBuffer();
        assertIae("Blake2b.hash256(ro result)", () -> Blake2b.hash256(BytesStore.wrap(roHash32), message));
        assertAllZero(roHash32, "Blake2b.hash256");
        assertIae("Blake2b.hash256(heap msg)", () -> Blake2b.hash256(null, heapMsg));
        assertIae("Blake2b.append256(heap dst)", () -> Blake2b.append256(heapOut, message));
        assertIae("SHA2.sha256(ro result)", () -> SHA2.sha256(BytesStore.wrap(roHash32), message));
        assertAllZero(roHash32, "SHA2.sha256");
        assertIae("SHA2.sha256(heap msg)", () -> SHA2.sha256(null, heapMsg));
        assertIae("SHA2.appendSha256(heap dst)", () -> SHA2.appendSha256(heapOut, message));

        // Deterministic seed rejection for heap and read-only wrong-size Bytes
        BytesStore roShortSeed = BytesStore.wrap(java.nio.ByteBuffer.allocateDirect(16).asReadOnlyBuffer());
        assertIae("EasyBox.KeyPair.deterministic(heap)", () -> EasyBox.KeyPair.deterministic(Bytes.wrapForRead(new byte[32])));
        assertIae("Signature.KeyPair.deterministic(heap)", () -> Signature.KeyPair.deterministic(Bytes.wrapForRead(new byte[32])));
        assertIae("EasyBox.Nonce.deterministic(ro short)", () -> EasyBox.Nonce.deterministic(null, roShortSeed));

        // Read-only ByteBuffer wrapped directly via Bytes.wrapForRead (instanceof Bytes)
        Bytes<?> roBytes = Bytes.wrapForRead(java.nio.ByteBuffer.allocateDirect(80).asReadOnlyBuffer());
        assertIae("Signature.sign(ro Bytes result)", () -> Signature.sign(roBytes, message, sigKp.secretKey.store));

        // MappedBytes chunk-straddle rejection for Blake2b, SHA2, Signature, EasyBox, SealedBox
        long page = OS.pageSize();
        java.io.File file = java.io.File.createTempFile("salt-raw-mapped-", ".bin");
        file.deleteOnExit();
        net.openhft.chronicle.bytes.MappedBytes mb = net.openhft.chronicle.bytes.MappedBytes.mappedBytes(file, page, 0);
        try {
            mb.zeroOut(0, page * 2);
            mb.addressForRead(page - 8);
            org.junit.Assert.assertFalse("test window must straddle mapped chunk safeLimit", mb.bytesStore().inside(page - 8, 16));
            mb.readPositionRemaining(page - 8, 16);
            assertIae("Signature.sign(straddle msg)", () -> Signature.sign(null, mb, sigKp.secretKey.store));
            assertIae("EasyBox.encrypt(straddle msg)", () -> EasyBox.encrypt(null, mb, nonce.store, bob.publicKey.store, alice.secretKey.store));
            assertIae("SealedBox.encrypt(straddle msg)", () -> SealedBox.encrypt(null, mb, sealKp.publicKey.store));
            assertIae("Blake2b.hash256(straddle msg)", () -> Blake2b.hash256(null, mb));
            assertIae("SHA2.sha256(straddle msg)", () -> SHA2.sha256(null, mb));

            mb.writePosition(page - 8);
            assertIae("Blake2b.append256(straddle dst)", () -> Blake2b.append256(mb, message));
            assertIae("SHA2.appendSha256(straddle dst)", () -> SHA2.appendSha256(mb, message));
        } finally {
            mb.releaseLast();
            file.delete();
        }
    }
}
