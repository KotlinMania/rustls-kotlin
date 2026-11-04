pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
}
plugins { id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0" }
dependencyResolutionManagement {
    repositories {
        // An explicit producer staging repository is allowed; never mavenLocal or source substitution.
        providers.gradleProperty("rustlsRepository").orNull?.let { location ->
            exclusiveContent {
                forRepository { maven { url = uri(location) } }
                filter {
                    includeModule("io.github.kotlinmania", "rustls-kotlin")
                    includeModule("io.github.kotlinmania", "rustls-kotlin-android")
                }
            }
        }
        providers.gradleProperty("publishedDependenciesRepository").orNull?.let { location ->
            maven {
                url = uri(location)
                content { includeGroup("io.github.kotlinmania") }
            }
        }
        google()
        mavenCentral()
    }
    versionCatalogs { create("libs") { from(files("../../gradle/libs.versions.toml")) } }
}
rootProject.name = "rustls-android-publication-consumer"
