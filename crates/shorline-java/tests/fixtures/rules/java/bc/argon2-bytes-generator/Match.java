package org.harborline.accounts;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;

/** Password hashes, by Argon2. */
final class PasswordHashes {
    Argon2BytesGenerator generator() {
        return new Argon2BytesGenerator();
    }
}
