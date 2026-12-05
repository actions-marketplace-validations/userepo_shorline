package org.harborline.identity;

import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.spec.ECGenParameterSpec;

/** Curve parameters handed to code elsewhere. */
final class CurveChoices {
    static final String LEGACY_CURVE = "secp384r1";

    ECGenParameterSpec standard() {
        return new ECGenParameterSpec("secp256r1");
    }

    ECGenParameterSpec byNistName() {
        return new ECGenParameterSpec("NIST P-521");
    }

    ECGenParameterSpec legacy() {
        return new ECGenParameterSpec(LEGACY_CURVE);
    }

    AlgorithmParameters forParameters(String curve) throws GeneralSecurityException {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new java.security.spec.ECGenParameterSpec(curve));
        return parameters;
    }
}
