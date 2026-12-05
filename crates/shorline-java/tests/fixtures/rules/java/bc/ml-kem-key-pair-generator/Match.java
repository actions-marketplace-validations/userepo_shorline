package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;

/** Key pairs for this service. */
final class KeyPairs {
    AsymmetricCipherKeyPair keys(SecureRandom random) {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768));
        return generator.generateKeyPair();
    }

    Object olderLibrary() {
        return new org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator();
    }
}
