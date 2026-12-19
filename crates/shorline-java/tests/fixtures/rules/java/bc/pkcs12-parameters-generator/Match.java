package org.harborline.vault;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.PKCS12ParametersGenerator;

/** Key store keys from a passphrase. */
final class StoreKeys {
    Object current() {
        return new PKCS12ParametersGenerator(new SHA256Digest());
    }

    Object older() {
        return new PKCS12ParametersGenerator(new SHA1Digest());
    }

    Object configured(Digest digest) {
        return new PKCS12ParametersGenerator(digest);
    }
}
