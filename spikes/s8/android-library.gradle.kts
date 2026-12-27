plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}
android {
    namespace = "com.duovault.spike.s8bridge"
    compileSdk = 35
    defaultConfig {
        minSdk = 29
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging { jniLibs { keepDebugSymbols += "**/libduovault_core.so" } }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    // Generated UniFFI Android cleaner uses @RequiresApi; same annotation version
    // already resolved transitively by the app's AndroidX Core 1.15.0.
    compileOnly("androidx.annotation:annotation:1.8.1")
}
