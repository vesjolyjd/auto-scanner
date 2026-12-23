plugins {
    kotlin("jvm") version "2.4.20"
    id("com.gradleup.shadow") version "9.6.1"
}

group = "com.example"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    // Burp provides Montoya API at runtime.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2025.3")

    implementation("com.fasterxml.jackson.core:jackson-databind:2.21.10")

    testImplementation("org.junit.jupiter:junit-jupiter-api:6.0.3")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:6.0.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:6.0.3")
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

tasks.test {
    useJUnitPlatform()
}

tasks.shadowJar {
    archiveBaseName.set("burp-plugin")
    archiveClassifier.set("")
    archiveVersion.set("")

    // No package relocation is configured, so Kotlin metadata remapping is unnecessary.
    @Suppress("DEPRECATION")
    enableKotlinModuleRemapping = false
}
