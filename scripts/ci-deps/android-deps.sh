#!/usr/bin/env bash
# Make the Android CI dependency set that .github/workflows/android.yml
# fetches from a ci-deps release of this repository, and print its pins.
#
#   scripts/ci-deps/android-deps.sh OUT_DIR
#
# OUT_DIR receives the files to publish as the release's assets:
#   android-gradle-modules-2.tar.gz   every external artifact the Android
#       build resolves (all *Classpath configurations, aapt2), as Gradle's
#       modules-2 cache, resolved into an empty Gradle home
#   android-all-instrumented-*.jar    Robolectric's runtime jars, checked
#       against Maven Central's sha1
# and prints the pins the workflow step holds (DECL_SHA256, MODULES_SHA256,
# the jars' sha256). Needs JAVA_HOME, ANDROID_HOME and gradle on PATH.
set -euo pipefail
OUT="${1:?usage: android-deps.sh OUT_DIR}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
GH="$(mktemp -d "${TMPDIR:-/tmp}/android-deps-gradle.XXXXXX")"
trap 'rm -rf "$GH"' EXIT

cd "$ROOT"
decl=$(find android \( -name '*.gradle.kts' -o -name gradle.properties \) -not -path '*/build/*' | LC_ALL=C sort | xargs cat | grep -vE '^[[:space:]]*version(Code|Name)[[:space:]]*=' | sha256sum | cut -d' ' -f1)

cat > "$GH/resolve.init.gradle.kts" <<'EOF'
allprojects {
    tasks.register("resolveDependencies") {
        doLast {
            val wanted = Regex("Classpath|_internal_aapt2_binary|lintChecks")
            project.configurations
                .filter { it.isCanBeResolved && wanted.containsMatchIn(it.name) }
                .forEach { c ->
                    c.incoming.artifactView {
                        lenient(false)
                        componentFilter { it is org.gradle.api.artifacts.component.ModuleComponentIdentifier }
                    }.files.files.size
                }
        }
    }
}
EOF
(cd android && GRADLE_USER_HOME="$GH/home" gradle --no-daemon -q -I "$GH/resolve.init.gradle.kts" \
  resolveDependencies :app:processDebugResources :probe:processDebugResources)
(cd "$GH/home/caches/modules-2" && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -cf - files-2.1 metadata-2.* | gzip -n -9 > "$OUT/android-gradle-modules-2.tar.gz")

robo=$(grep -oE 'org\.robolectric:robolectric:[0-9.]+' android/app/build.gradle.kts | cut -d: -f3)
echo "ROBOLECTRIC: $robo"
# The jars Robolectric $robo asks for (its DefaultSdkProvider: SDK 34 and 35).
for v in 14-robolectric-10818077-i7 15-robolectric-12650502-i7; do
  f="android-all-instrumented-$v.jar"
  base="https://repo1.maven.org/maven2/org/robolectric/android-all-instrumented/$v/$f"
  curl -fsSL -o "$OUT/$f" "$base"
  echo "$(curl -fsSL "$base.sha1")  $OUT/$f" | sha1sum -c - >/dev/null
  echo "$f $(sha256sum "$OUT/$f" | cut -d' ' -f1)"
done
echo "DECL_SHA256: $decl"
echo "MODULES_SHA256: $(sha256sum "$OUT/android-gradle-modules-2.tar.gz" | cut -d' ' -f1)"
