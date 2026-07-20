# R8 / ProGuard rules for the release build.
#
# Keep crash lines readable in a shrunk build.
-keepattributes SourceFile,LineNumberTable

# The app parses every JSON bundle (signatures, heuristics, reputation) by hand
# through org.json -- there is no Gson/Moshi/reflection binding -- so the data
# classes are constructed by ordinary calls and R8 can rename and shrink them
# freely. No -keep is needed for them, and adding one would only bloat the build.

# Android entry points (Activities, Services, Receivers, Providers) are kept
# automatically from the merged manifest, so they need no explicit rule either.

# ViewBinding classes are referenced from code that R8 can see, so they survive
# without a keep rule.

# JobService subclasses are instantiated by the platform by name. The manifest
# keeps them, but pin the package explicitly so a future un-manifested worker is
# not silently stripped.
-keep class com.sentinel.antivirus.service.** extends android.app.job.JobService { *; }

# BroadcastReceivers the system starts by name.
-keep class * extends android.content.BroadcastReceiver { *; }

# TensorFlow Lite reaches its classes through JNI, which R8 cannot see, so the
# shrinker would strip them and the on-device model would fail to load. The AAR
# ships its own consumer rules, but pin the runtime explicitly since this build
# is verified on a device, not here.
-keep class org.tensorflow.lite.** { *; }
-dontwarn org.tensorflow.lite.**
