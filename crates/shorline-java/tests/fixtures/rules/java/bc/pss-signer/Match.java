package org.harborline.billing;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.signers.PSSSigner;

/** Statement signatures. */
final class StatementSigner {
    Object signer() {
        return new PSSSigner(new RSAEngine(), new SHA256Digest(), 32);
    }

    Object withMaskDigest() {
        return new PSSSigner(new RSABlindedEngine(), new SHA512Digest(), new SHA512Digest(), 64);
    }
}
