/*
 * Copyright 2013-2026 chronicle.software; SPDX-License-Identifier: Apache-2.0
 */
package net.openhft.chronicle.salt;

import org.junit.Test;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.jar.JarFile;

import static org.junit.Assert.*;

public class PackagedBridgeIT {
    @Test
    public void loadsBridgeFromPackagedJar() throws Exception {
        Path jar = Paths.get(System.getProperty("packagedSalt")).toRealPath();
        try (JarFile archive = new JarFile(jar.toFile())) {
            assertNotNull(archive.getJarEntry("linux/" + System.getProperty("os.arch") + "/" + System.mapLibraryName("bridge")));
        }
        URL artifact = jar.toUri().toURL();
        try (URLClassLoader loader = new URLClassLoader(new URL[]{artifact}, null)) {
            Class<?> bridge = Class.forName("net.openhft.chronicle.salt.Bridge", true, loader);
            assertEquals(artifact, bridge.getProtectionDomain().getCodeSource().getLocation());
            assertTrue("native bridge loaded", bridge.getField("LOADED").getBoolean(null));
        }
    }
}
