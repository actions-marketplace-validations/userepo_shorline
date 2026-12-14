package org.harborline.registry;

import java.security.PrivateKey;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Signers for the certificates the registry issues. */
final class IssuerSigners {
    private static final String DEVICE_SIGNATURE = "SHA384withECDSA";

    ContentSigner server(PrivateKey key) throws OperatorCreationException {
        return new JcaContentSignerBuilder("SHA256WithRSAEncryption").build(key);
    }

    ContentSigner device(PrivateKey key) throws OperatorCreationException {
        return new JcaContentSignerBuilder(DEVICE_SIGNATURE).setProvider("BC").build(key);
    }

    ContentSigner probabilistic(PrivateKey key) throws OperatorCreationException {
        return new JcaContentSignerBuilder("SHA256withRSAandMGF1").build(key);
    }

    ContentSigner certificatesBefore2016(PrivateKey key) throws OperatorCreationException {
        return new JcaContentSignerBuilder("SHA1withRSA").build(key);
    }

    ContentSigner matching(PrivateKey key) throws OperatorCreationException {
        return new JcaContentSignerBuilder(key.getAlgorithm()).build(key);
    }
}
