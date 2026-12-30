package org.harborline.ballots;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.ElGamalKeyPairGenerator;
import org.bouncycastle.crypto.params.ElGamalKeyGenerationParameters;

/** Makes the keys that crew ballots are sealed under. */
final class BallotKeys {
    AsymmetricCipherKeyPair keys(ElGamalKeyGenerationParameters parameters) {
        ElGamalKeyPairGenerator generator = new ElGamalKeyPairGenerator();
        generator.init(parameters);
        return generator.generateKeyPair();
    }
}
