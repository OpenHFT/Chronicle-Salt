/*
 * Copyright 2013-2026 chronicle.software; SPDX-License-Identifier: Apache-2.0
 */
package net.openhft.chronicle.salt;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.Test;
import static org.junit.Assert.*;

public class LibraryExtractionTest {
    @Test
    public void readsThroughEofEvenWhenAvailableIsZero() throws IOException {
        byte[] library = {0, 3, 4, -1, 5};
        Path target = Bridge.extractLibrary(new ByteArrayInputStream(library) {
            @Override public int available() { return 0; }
        }, "libbridge.so");
        try {
            assertArrayEquals(library, Files.readAllBytes(target));
        } finally {
            Files.deleteIfExists(target);
        }
    }
}
