plugins {

    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}
android {
    namespace = "com.idyllicvision.bare.signer"
    compileSdk = 36

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")

        externalNativeBuild {
            cmake {
                cppFlags += ""
                arguments += listOf("-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON")
            }
        }

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
}


val npmAndroidDir = layout.projectDirectory.dir("../libs/android")

tasks.register<Copy>("copyAarToNpmAndroid") {
    dependsOn("assembleRelease")
    val aar = file("$buildDir/outputs/aar/${project.name}-release.aar")
    from(aar)
    into(npmAndroidDir)
    rename { "bare-signer-android.aar" } // итоговое имя, которое будет в npm-пакете
}
dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("androidx.fragment:fragment-ktx:1.7.1")
    implementation("androidx.biometric:biometric:1.2.0-alpha05")
}
