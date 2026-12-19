package org.harborline.vault;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.OpenSSLPBEParametersGenerator;

/** Keys of files that OpenSSL encrypted. */
final class ImportedFiles {
    Object current() {
        return new OpenSSLPBEParametersGenerator(new SHA256Digest());
    }

    Object older() {
        return new OpenSSLPBEParametersGenerator(new SHA1Digest());
    }

    Object byDefault() {
        return new OpenSSLPBEParametersGenerator();
    }

    Object configured(Digest digest) {
        return new OpenSSLPBEParametersGenerator(digest);
    }
}
