plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

// Real local-only OTP evidence is compiled only when an explicit test property is set.
// The normal connected suite and Release artifact do not contain this fixture.
val mobileOtpEvidence = providers.gradleProperty("duetvaultMobileOtpEvidence").orNull
require(mobileOtpEvidence == null || mobileOtpEvidence == "true") { "Invalid OTP evidence property" }
val mobilePeerEvidence = providers.gradleProperty("duetvaultMobilePeerEvidence").orNull
require(mobilePeerEvidence == null || mobilePeerEvidence == "true") { "Invalid peer evidence property" }

// Két thử có mã hóa (ADR-0015): cần tools/mobile/build_dev_vault_android.sh chạy trước.
// Không bật thì src/devVaultOff thế chỗ. Release không bao giờ thấy các thư mục này.
val devVault = providers.gradleProperty("duetvaultDevVault").orNull
require(devVault == null || devVault == "true") { "Invalid dev vault property" }
val devVaultBuilt = rootProject.layout.projectDirectory.dir("generated/dev-vault")

android {
    sourceSets.getByName("debug").assets.srcDir("../../design/demo")
    sourceSets.getByName("androidTestDebug").assets.srcDir("../../design/demo-tests")
    if (devVault == "true") {
        sourceSets.getByName("debug") {
            java.srcDirs("src/devVault/java", devVaultBuilt.dir("java"))
            res.srcDir("src/devVault/res")
            jniLibs.srcDir(devVaultBuilt.dir("jniLibs"))
        }
        sourceSets.getByName("testDebug").java.srcDir("src/testDevVault/java")
        sourceSets.getByName("androidTestDebug").java.srcDir("src/androidTestDevVault/java")
        // Bài kiểm trên máy tính gọi lõi Rust thật, dựng cho chính máy đó.
        testOptions.unitTests.all {
            it.systemProperty("jna.library.path", devVaultBuilt.dir("host").asFile.path)
            it.inputs.dir(devVaultBuilt.dir("host"))
        }
    } else {
        sourceSets.getByName("debug").java.srcDir("src/devVaultOff/java")
    }
    if (mobileOtpEvidence == "true") {
        sourceSets.getByName("androidTestDebug").java.srcDir("src/androidTestDevOtpEvidence/java")
    }
    if (mobilePeerEvidence == "true") {
        sourceSets.getByName("androidTestDebug").java.srcDir("src/androidTestDevPeerEvidence/java")
    }
    namespace = "com.duovault.app"
    compileSdk = 35

    defaultConfig {
        // Tạm: đổi theo tên miền thật trước khi tạo app trên Play Console.
        applicationId = "com.duovault.app"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
        allWarningsAsErrors = true
    }

    buildFeatures {
        compose = true
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    debugImplementation(libs.androidx.compose.ui.tooling)

    if (devVault == "true") {
        debugImplementation(variantOf(libs.jna) { artifactType("aar") })
        testImplementation(libs.jna)
    }

    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
}
