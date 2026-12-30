import org.jetbrains.compose.desktop.application.dsl.TargetFormat

plugins {
    kotlin("jvm") version "2.0.21"
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21"
    id("org.jetbrains.compose") version "1.7.3"
}

group = "com.shik"
version = "1.0.0"

repositories {
    google()
    mavenCentral()
}

dependencies {
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)
    implementation(compose.foundation)
    // همان کتابخانه QR نسخه موبایل
    implementation("com.google.zxing:core:3.5.3")
    // همان JSON اندروید تا قالب پیام‌ها دقیقاً یکی باشد
    implementation("org.json:json:20240303")
}

kotlin {
    jvmToolchain(17)
}

compose.desktop {
    application {
        mainClass = "com.shik.desktop.MainKt"

        nativeDistributions {
            targetFormats(TargetFormat.Exe)
            packageName = "Shik"
            packageVersion = "1.0.0"
            description = "Shik Desktop - fast encrypted file transfer"
            vendor = "Hesam Sharifi"
            windows {
                // نصب برای کاربر فعلی، بدون نیاز به دسترسی ادمین
                perUserInstall = true
                menuGroup = "Shik"
            }
        }
    }
}

// تست خودکار پروتکل روی لوپ‌بک: میزبان و مهمان دسکتاپ به هم وصل می‌شوند و فایل ردوبدل می‌کنند.
tasks.register<JavaExec>("protocolSelfTest") {
    group = "verification"
    description = "Loopback test of the Shik protocol (QR envelope + full-duplex transfer)."
    mainClass.set("com.shik.desktop.protocol.SelfTestKt")
    classpath = sourceSets["main"].runtimeClasspath
}
