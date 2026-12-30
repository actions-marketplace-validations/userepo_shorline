package org.harborline.identity;

import java.io.IOException;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;

/** Reads the parameters stored beside sealed records. */
final class StoredParameters {
    AlgorithmParameters curve(byte[] encoded) throws GeneralSecurityException, IOException {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(encoded);
        return parameters;
    }

    AlgorithmParameters keyWrap() throws GeneralSecurityException {
        return AlgorithmParameters.getInstance("OAEP");
    }

    AlgorithmParameters initializationVector(String provider) throws GeneralSecurityException {
        return AlgorithmParameters.getInstance("AES", provider);
    }

    AlgorithmParameters password() throws GeneralSecurityException {
        return java.security.AlgorithmParameters.getInstance("PBEWithMD5AndDES");
    }

    /** GCM runs over any block cipher, so its parameters name none. */
    AlgorithmParameters tagLength() throws GeneralSecurityException {
        return AlgorithmParameters.getInstance("GCM");
    }

    AlgorithmParameters recorded(String algorithm) throws GeneralSecurityException {
        return AlgorithmParameters.getInstance(algorithm);
    }
}
