// A nested comment, a BOM, and versions that are not known.
dependencies {
    /* Retired:
       /* implementation("org.bouncycastle:bcprov-jdk15on:1.70") */
       implementation("org.bouncycastle:bcpkix-jdk15on:1.70")
    */
    implementation(platform("org.harborline:harbor-bom:2.0"))
    implementation("org.bouncycastle:bcprov-jdk18on")
    implementation("org.bouncycastle:bcpkix-jdk18on:${libs.versions.bouncycastle.get()}")
    implementation("org.harborline:harbor-core:2.0")
}
