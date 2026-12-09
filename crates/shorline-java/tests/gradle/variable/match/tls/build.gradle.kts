// A Kotlin extra property, and a version from the root script.
val conscryptVersion by extra("2.5.2")
val bouncycastleVersion: String by rootProject.extra
dependencies {
    implementation("org.conscrypt:conscrypt-openjdk-uber:$conscryptVersion")
    implementation("org.bouncycastle:bcpkix-jdk18on:$bouncycastleVersion")
}
