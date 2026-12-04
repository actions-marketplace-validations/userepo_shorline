package org.harborline.release;

import java.security.GeneralSecurityException;
import java.security.Signature;

/** Signature schemes used to sign and check release bundles. */
final class BundleSigner {
    Signature current() throws GeneralSecurityException {
        return Signature.getInstance("SHA256withECDSA");
    }

    Signature rsa() throws GeneralSecurityException {
        return Signature.getInstance("SHA256withRSA");
    }

    Signature probabilistic() throws GeneralSecurityException {
        return Signature.getInstance("RSASSA-PSS");
    }

    Signature probabilisticByItsOlderName() throws GeneralSecurityException {
        return Signature.getInstance("SHA512withRSAandMGF1");
    }

    Signature edwards() throws GeneralSecurityException {
        return Signature.getInstance("Ed25519");
    }

    Signature fixedWidth() throws GeneralSecurityException {
        return Signature.getInstance("SHA384withECDSAinP1363Format");
    }

    Signature bundlesBefore2015() throws GeneralSecurityException {
        return Signature.getInstance("SHA1withRSA");
    }

    Signature oldestBundles() throws GeneralSecurityException {
        return Signature.getInstance("MD5withRSA");
    }

    Signature oldDsa() throws GeneralSecurityException {
        return Signature.getInstance("SHA1withDSA");
    }

    Signature postQuantum() throws GeneralSecurityException {
        return Signature.getInstance("ML-DSA-65");
    }

    Signature unfamiliar() throws GeneralSecurityException {
        return Signature.getInstance("SHA256withSM2");
    }
}
