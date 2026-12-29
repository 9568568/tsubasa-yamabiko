# Keep kotlinx.serialization serializers & models
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt

-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.theslugger.**$$serializer { *; }
-keepclassmembers class com.theslugger.** {
    *** Companion;
}
-keepclasseswithmembers class com.theslugger.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Keep JNI native bridge for libtsubasa_gf.so
-keep class com.theslugger.tsubasa.fec.NativeGF256 {
    native <methods>;
}
