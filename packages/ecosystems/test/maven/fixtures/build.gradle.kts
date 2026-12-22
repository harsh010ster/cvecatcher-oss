plugins {
    java
    id("org.springframework.boot") version "3.2.0" // plugin ids are not coordinates
}

dependencies {
    implementation("com.fasterxml.jackson.core:jackson-databind:2.15.+")
    implementation("com.google.guava:guava:32.1.2-jre")
    runtimeOnly("org.apache.logging.log4j:log4j-core:2.14.1")
    // implementation("commented.out:thing:1.0")
    /* testImplementation("also.commented:out:2.0") */
}

repositories { maven { url = uri("https://repo.example.com/maven2") } }
