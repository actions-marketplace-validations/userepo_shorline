package org.harborline.vault;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.PKCS5S1ParametersGenerator;

/** Vault keys from a passphrase, by PBKDF1. */
final class VaultKeys {
    Object current() {
        return new PKCS5S1ParametersGenerator(new SHA256Digest());
    }

    Object older() {
        return new PKCS5S1ParametersGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new PKCS5S1ParametersGenerator(digest);
    }
}
