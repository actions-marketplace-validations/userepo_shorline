package org.harborline.ballots;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.ElGamalKeyPairGenerator;

/** Uses a generator made elsewhere. */
final class BallotKeyReader {
    AsymmetricCipherKeyPair next(ElGamalKeyPairGenerator generator) {
        return generator.generateKeyPair();
    }
}
