plugins {
    id("com.android.application")
    id("dev.flutter.flutter-gradle-plugin")
}

// The key that a release is signed with is nowhere in this repository: the environment names its file.
val signed = System.getenv("YAMABIKO_KEYSTORE")

android {
    namespace = "io.github.afk_in_rl.yamabiko"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "io.github.afk_in_rl.yamabiko"
        minSdk = 26
        targetSdk = flutter.targetSdkVersion
        // 313.91.0 is 313.91 here, and 313091.
        val (generation, build) = flutter.versionName!!.split('.').map(String::toInt)
        versionCode = generation * 1000 + build
        versionName = "%d.%02d".format(generation, build)
    }

    signingConfigs {
        create("ours") {
            storeFile = signed?.let(::file)
            storePassword = System.getenv("YAMABIKO_KEYSTORE_PASSWORD")
            keyAlias = "yamabiko"
            keyPassword = System.getenv("YAMABIKO_KEYSTORE_PASSWORD")
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName(if (signed != null) "ours" else "debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    implementation(files("libs/core.aar")) // core.sh
}
