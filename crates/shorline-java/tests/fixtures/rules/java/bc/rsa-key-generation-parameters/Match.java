package org.harborline.vault;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;

/** Key parameters handed to a generator elsewhere. */
final class KeyParameters {
    RSAKeyGenerationParameters parameters(SecureRandom random) {
        return new RSAKeyGenerationParameters(BigInteger.valueOf(65537), random, 4096, 112);
    }
}
