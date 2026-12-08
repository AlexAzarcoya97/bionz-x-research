plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.bionz.a7m3loader"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.bionz.a7m3loader"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "3.0-usb-ram-alex"
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    // Kotlin sources live under src/main/kotlin.
    sourceSets["main"].java.srcDirs("src/main/kotlin")

    // Keep the embedded binaries byte-exact and fast to read from AssetManager.
    androidResources {
        noCompress += listOf("tar", "so")
    }
}

dependencies {
    // Pure-framework app: no AndroidX, only the Kotlin stdlib the plugin adds.
}
