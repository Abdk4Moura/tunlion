plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.tunlion.android"
    compileSdk = 35
    signingConfigs.getByName("debug") {
        storeFile = rootProject.file(".signing/preview.keystore")
        storePassword = "android"
        keyAlias = "androiddebugkey"
        keyPassword = "android"
    }
    val releaseKeystore = System.getenv("ANDROID_KEYSTORE_PATH")
    if (releaseKeystore != null) {
        signingConfigs.create("release") {
            storeFile = file(releaseKeystore)
            storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
            keyAlias = System.getenv("ANDROID_KEY_ALIAS")
            keyPassword = System.getenv("ANDROID_KEY_PASSWORD")
        }
    }
    defaultConfig.ndk.abiFilters.addAll(listOf("arm64-v8a", "x86_64"))
    packaging.jniLibs.useLegacyPackaging = true

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "com.tunlion.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 907
        versionName = "0.9.7"
        manifestPlaceholders["appLabel"] = "Tunlion"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // The build's source head, for design-review notes (debug only).
    buildTypes.getByName("debug") {
        val sha = providers.exec { commandLine("git", "rev-parse", "--short=9", "HEAD"); isIgnoreExitValue = true }
            .standardOutput.asText.map { it.trim().ifEmpty { "unknown" } }.getOrElse("unknown")
        resValue("string", "build_sha", sha)
    }
    // A build that sits beside the real app: its own id and name, so it shares no data, mesh or keys.
    buildTypes.create("ownerproof") {
        initWith(buildTypes.getByName("debug"))
        applicationIdSuffix = ".ownerproof"
        manifestPlaceholders["appLabel"] = "Tunlion proof"
        matchingFallbacks += "debug"
    }
    buildTypes.getByName("release") {
        resValue("string", "build_sha", "release")
        if (releaseKeystore != null) signingConfig = signingConfigs.getByName("release")
    }

    buildFeatures {
        compose = true
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:core-ktx:1.6.1")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation(platform("androidx.compose:compose-bom:2025.04.01"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
    implementation("androidx.navigation:navigation-compose:2.9.0")
    // QR codes drawn on the phone (Apache-2.0, pure Java, no network).
    implementation("com.google.zxing:core:3.5.3")
    // BiometricPrompt with a Keystore CryptoObject (the sealed recovery copy).
    implementation("androidx.biometric:biometric:1.1.0")
    // biometric 1.1.0 brings fragment 1.2.5, whose FragmentActivity refuses the Activity Result
    // API's request codes ("Can only use lower 16 bits"): every picker and permission launcher
    // crashed. A current fragment hands them to the activity's result registry.
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    // The recovery sheet goes to the system print dialog, nowhere else.
    implementation("androidx.print:print:1.0.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.documentfile:documentfile:1.0.1")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    implementation(platform("androidx.compose:compose-bom:2025.04.01"))
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")
    debugImplementation("androidx.compose.ui:ui-tooling")
}

// uxdebug: the owner phone build (applicationId only; the Mac re-signs the APK
// with the uxdebug key, which never leaves the Mac). The mockup at dovm:5717
// regenerates from open Android PRs built this way.
if (providers.gradleProperty("uxdebug").isPresent) android.defaultConfig.applicationId = "com.tunlion.android.uxdebug"
