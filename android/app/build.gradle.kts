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
        versionCode = 910
        versionName = "0.9.10"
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

    // The debug demo serves the access contract's fixtures (desktop/common/access-contract, the brief's
    // section 6 JSON) as Kotlin strings, so the demo and the crawl need no assets or context.
    sourceSets.getByName("debug").java.srcDir(layout.buildDirectory.dir("generated/accessFixtures"))

    testOptions.unitTests.isIncludeAndroidResources = true
    testOptions.unitTests.all {
        // AccessShots writes PNGs only when asked (ACCESS_SHOTS_DIR); Roborazzi records when told to.
        it.systemProperty("roborazzi.test.record", "true")
        it.environment("ACCESS_SHOTS_DIR", System.getenv("ACCESS_SHOTS_DIR") ?: "")
        it.environment("ACCESS_SHOTS_ONLY", System.getenv("ACCESS_SHOTS_ONLY") ?: "")
        it.inputs.property("accessShotsDir", System.getenv("ACCESS_SHOTS_DIR") ?: "")
        // AccessCoreTest runs the access calls against the host build of this checkout's core over JNA
        // (CORE_LIB_DIR: the directory holding libtunlion_core.so).
        // Unset, it is left alone: a harness that sets jna.library.path itself keeps its own.
        System.getenv("CORE_LIB_DIR")?.let { dir -> it.systemProperty("jna.library.path", dir) }
        it.inputs.property("coreLibDir", System.getenv("CORE_LIB_DIR") ?: "")
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

val accessFixtures = tasks.register("accessFixtures") {
    val src = rootProject.file("../desktop/common/access-contract")
    val out = layout.buildDirectory.file("generated/accessFixtures/com/tunlion/android/AccessFixtures.kt")
    inputs.dir(src)
    outputs.file(out)
    doLast {
        val q = "\"\"\""
        val body = src.listFiles { f -> f.extension == "json" }!!.sortedBy { it.name }.joinToString("\n") { f ->
            val name = f.nameWithoutExtension.split('-').mapIndexed { i, w -> if (i == 0) w else w.replaceFirstChar(Char::uppercase) }.joinToString("")
            "    const val $name = $q" + f.readText().replace("$", "\${'$'}") + "$q"
        }
        out.get().asFile.apply { parentFile.mkdirs() }.writeText("package com.tunlion.android\n\n/** Generated from desktop/common/access-contract. */\nobject AccessFixtures {\n$body\n}\n")
    }
}
tasks.matching { it.name.startsWith("compile") && it.name.contains("Debug") && it.name.contains("Kotlin") }.configureEach { dependsOn(accessFixtures) }

// The verb table both apps word rules with (desktop/common/access-contract/verbs.json; the desktop reads the
// same file): "send files to", "open a shell on". Generated into the main source set as a Kotlin map.
android.sourceSets.getByName("main").java.srcDir(layout.buildDirectory.dir("generated/accessVerbs"))
val accessVerbs = tasks.register("accessVerbs") {
    val src = rootProject.file("../desktop/common/access-contract/verbs.json")
    val out = layout.buildDirectory.file("generated/accessVerbs/com/tunlion/android/AccessVerbs.kt")
    inputs.file(src)
    outputs.file(out)
    doLast {
        val rows = Regex("""\{"verb": "([^"]+)", "phrase": "([^"]+)", "prep": "([^"]+)"\}""").findAll(src.readText()).map { it.destructured }.toList()
        check(rows.size >= 4) { "verbs.json: expected the verb rows" }
        val body = rows.joinToString(",\n") { (v, ph, pr) -> "        \"$v\" to Pair(\"$ph\", \"$pr\")" }
        out.get().asFile.apply { parentFile.mkdirs() }.writeText("package com.tunlion.android\n\n/** Generated from desktop/common/access-contract/verbs.json: verb to (phrase, preposition). */\nobject AccessVerbs {\n    val TABLE: Map<String, Pair<String, String>> = mapOf(\n$body\n    )\n}\n")
    }
}
tasks.matching { it.name.startsWith("compile") && it.name.contains("Kotlin") }.configureEach { dependsOn(accessVerbs) }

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
    // The desktop JNA jar carries the host's libjnidispatch (the app's @aar has only Android's).
    testImplementation("net.java.dev.jna:jna:5.17.0")
    // Compose UI tests on the JVM (the access screens): Robolectric, no device.
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation(platform("androidx.compose:compose-bom:2025.04.01"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("androidx.test.ext:junit:1.2.1")
    // The access screens' JVM screenshots (AccessShots, scripts/access-shots.sh).
    testImplementation("io.github.takahirom.roborazzi:roborazzi:1.40.1")
    testImplementation("io.github.takahirom.roborazzi:roborazzi-compose:1.40.1")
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
