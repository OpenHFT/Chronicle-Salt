/*
 * Copyright 2016-2020 chronicle.software
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package net.openhft.chronicle.salt;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Locale;

/**
 * The current versions of JNR-FFI (2.1.7-9 at least) have a bug whereby the 6th argument in a function call is getting corrupted. This
 * breaks the secret key address in the easy-box calls to libsodium. (All other functions used in libsodium are &gt; 6 args) For the time
 * being, switch to JNI for the two easy-box calls.
 * <p>
 * See https://github.com/OpenHFT/Chronicle-Salt/issues/13
 */

public class Bridge {
    public static final boolean LOADED = loadBridge();

    private static boolean loadBridge() {
        String filename = System.mapLibraryName("bridge");
        String platform = System.getProperty("os.name").toLowerCase(Locale.ROOT) + "/"
                + System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        URL resource = Bridge.class.getResource("/" + platform + "/" + filename);
        if (resource == null)
            resource = Bridge.class.getResource("/" + filename);
        if (resource != null) {
            try {
                if ("file".equals(resource.getProtocol())) {
                    System.load(Paths.get(resource.toURI()).toString());
                } else {
                    try (InputStream input = resource.openStream()) {
                        Path library = extractLibrary(input, filename);
                        System.load(library.toString());
                    }
                }
                return true;
            } catch (IOException | java.net.URISyntaxException | UnsatisfiedLinkError ignored) {
                // The application may provide a compatible bridge on its native search path.
            }
        }
        try {
            System.loadLibrary("bridge");
            return true;
        } catch (UnsatisfiedLinkError unavailable) {
            return false;
        }
    }

    static Path extractLibrary(InputStream input, String filename) throws IOException {
        Path file = Files.createTempFile("chronicle-salt-", "-" + filename);
        boolean copied = false;
        try {
            Files.copy(input, file, StandardCopyOption.REPLACE_EXISTING);
            file.toFile().deleteOnExit();
            copied = true;
            return file;
        } finally {
            if (!copied)
                Files.deleteIfExists(file);
        }
    }

    public native static int crypto_box_easy(long result, long message, long length, long nonce, long publicKey, long secretKey);

    public native static int crypto_box_open_easy(long result, long ciphertext, long length, long nonce, long publicKey, long secretKey);

}
