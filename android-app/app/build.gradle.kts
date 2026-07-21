import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// The VirusTotal API key is read from local.properties (git-ignored, never
// committed) and exposed to code via BuildConfig.VIRUSTOTAL_API_KEY.
val localProps = Properties().apply {
    val f = rootProject.file("local.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
val virusTotalKey: String = localProps.getProperty("VIRUSTOTAL_API_KEY", "")

android {
    namespace = "com.sentinel.antivirus"
    // The brief scopes this project to API 28-34. compile, target and min all
    // sit inside that range, so what we build against is what we claim to
    // support -- compiling against 35 while targeting 34 invites a reviewer to
    // ask which number is real.
    compileSdk = 34

    defaultConfig {
        applicationId = "com.sentinel.antivirus"
        // 28 (Android 9) drops Android 7 and 8. A real cost, taken deliberately:
        // the brief names 28-34 as the target range.
        minSdk = 28
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"

        buildConfigField("String", "VIRUSTOTAL_API_KEY", "\"$virusTotalKey\"")

        // TensorFlow Lite ships a native library per CPU type. Keeping only the
        // two that matter for API 28-34 -- 64-bit ARM (every modern phone) and
        // x86_64 (the Android Studio emulator) -- drops the 32-bit and old-x86
        // copies and roughly halves the TFLite weight in the APK. A 32-bit-only
        // device is out of scope for this project's target range.
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            // R8 shrinks and optimises the release build: unused classes and
            // methods are dropped, names shortened. The debug APK carries the
            // whole of Material + AppCompat unshrunk; a release build keeps only
            // what is reachable, roughly halving the download. Resource shrinking
            // then drops assets no reachable code references.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.documentfile:documentfile:1.0.1")

    // TensorFlow Lite: runs the on-device zero-day model (assets/zeroday.tflite).
    // Ships native inference libraries, so it is the one dependency that adds a
    // few MB to the APK -- the cost of a real TFLite runtime rather than the
    // pure-Kotlin logistic model, which stays as the tested fallback.
    implementation("org.tensorflow:tensorflow-lite:2.16.1")

    testImplementation("junit:junit:4.13.2")

    // The android.jar on the unit-test classpath is stubbed: every org.json
    // method throws "not mocked", so rule- and signature-bundle parsing could
    // not be tested at all. This is the same API, really implemented, and it is
    // test-only -- the app still uses the platform's copy at runtime.
    testImplementation("org.json:json:20240303")
}

// Forward the corpus properties to the test JVM. Gradle does not pass -D
// through by default, so without this CorpusEvaluationTest would see no corpus
// and skip itself silently -- reporting success while measuring nothing.
tasks.withType<Test>().configureEach {
    listOf("avengine.corpus", "avengine.corpus.label", "avengine.corpus.verbose", "avengine.features.out").forEach { key ->
        System.getProperty(key)?.let { systemProperty(key, it) }
    }
}
