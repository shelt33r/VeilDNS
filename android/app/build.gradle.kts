plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "dev.shelt33r.veildns"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.shelt33r.veildns"
        minSdk = 28
        targetSdk = 35

        val ciRunNumber = System.getenv("GITHUB_RUN_NUMBER")?.toIntOrNull()
        val ciShortSha = System.getenv("GITHUB_SHA")?.take(7)
        val envVersionCode = System.getenv("VEILDNS_VERSION_CODE")?.toIntOrNull()
        val envVersionName = System.getenv("VEILDNS_VERSION_NAME")?.takeIf { it.isNotBlank() }

        versionCode = envVersionCode ?: ciRunNumber ?: 1
        versionName = envVersionName ?: when {
            ciRunNumber != null && ciShortSha != null -> "1.0.$ciRunNumber-$ciShortSha"
            ciRunNumber != null -> "1.0.$ciRunNumber"
            else -> "1.0.0-local"
        }

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }

        externalNativeBuild {
            cmake {
                cppFlags("-std=c++17", "-fexceptions")
                arguments("-DANDROID_STL=c++_static")
            }
        }
        resourceConfigurations += listOf("en", "ru")
    }

    signingConfigs {
        create("release") {
            val keystorePath = System.getenv("VEILDNS_KEYSTORE_PATH")
            if (!keystorePath.isNullOrBlank()) {
                storeFile = file(keystorePath)
                storePassword = System.getenv("VEILDNS_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("VEILDNS_KEY_ALIAS")
                keyPassword = System.getenv("VEILDNS_KEY_PASSWORD")
            } else {
                val debugSigning = signingConfigs.getByName("debug")
                storeFile = debugSigning.storeFile
                storePassword = debugSigning.storePassword
                keyAlias = debugSigning.keyAlias
                keyPassword = debugSigning.keyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        resources {
            excludes += listOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "META-INF/*.kotlin_module",
                "DebugProbesKt.bin"
            )
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")

    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
